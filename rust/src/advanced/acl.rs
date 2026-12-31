// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, ensure, Context, Result};
use ed25519_dalek::VerifyingKey;
use openssl::hash::MessageDigest;
use openssl::pkey::{HasPublic, PKeyRef, Private};
use openssl::rsa::Padding;
use openssl::sign::{RsaPssSaltlen, Signer, Verifier};
use openssl::x509::{X509Ref, X509};

use crate::bencode::{bytes, dict, encode, Value};
use crate::crypto::sha1;
use crate::wire::PeerId;

use super::certificate::certificate_id;
use super::{keccak, UserId};

const MAX_ENTRIES: usize = 4096;

pub(super) struct Acl {
    records: BTreeMap<Vec<u8>, Value>,
    pub(super) hash: [u8; 20],
}

pub(crate) fn entry_id(record: &Value) -> Result<Vec<u8>> {
    let main = record.field("main")?;
    let id = match main.num("type")? {
        1 => keccak(&encode(main.field("public_keys")?)).to_vec(),
        2 => {
            let id = main.data("id")?;
            ensure!(id.len() == 8, "invalid advanced grant ID");
            id.to_vec()
        }
        3 => certificate_id(X509::from_der(main.data("cert")?)?.subject_name())?.to_vec(),
        _ => bail!("invalid advanced ACL entry type"),
    };
    Ok(id)
}

pub(crate) fn entry_digest(entry: &Value) -> Result<[u8; 20]> {
    let record = dict([
        ("main", entry.field("main")?.clone()),
        ("signature", entry.field("signature")?.clone()),
    ]);
    Ok(sha1(&[&encode(&record)]))
}

impl Acl {
    pub(super) fn new(records: impl IntoIterator<Item = Value>) -> Result<Self> {
        let mut ordered = BTreeMap::new();
        for mut record in records {
            ensure!(ordered.len() < MAX_ENTRIES, "advanced ACL exceeds capacity");
            record.put("hash", bytes(entry_digest(&record)?));
            ensure!(
                ordered.insert(entry_id(&record)?, record).is_none(),
                "duplicate advanced ACL entry"
            );
        }
        Self::from_ordered(ordered)
    }

    fn from_ordered(records: BTreeMap<Vec<u8>, Value>) -> Result<Self> {
        ensure!(
            !records.is_empty() && records.len() <= MAX_ENTRIES,
            "invalid advanced ACL size"
        );
        let mut hashes = Vec::with_capacity(records.len() * 20);
        for entry in records.values() {
            hashes.extend(entry.data("hash")?);
        }
        Ok(Self {
            records,
            hash: sha1(&[&hashes]),
        })
    }

    pub(super) fn verified(entries: &[Value], root: &X509Ref) -> Result<Self> {
        ensure!(
            entries.len() <= MAX_ENTRIES,
            "advanced ACL exceeds capacity"
        );
        let root_key = root.public_key()?;
        let issuer = certificate_id(root.subject_name())?;
        for entry in entries {
            verify_record(entry, &root_key, &issuer)?;
        }
        Self::new(entries.iter().cloned())
    }

    pub(super) fn records(&self) -> Vec<Value> {
        self.records.values().cloned().collect()
    }

    pub(super) fn record(&self, ident: &[u8]) -> Result<Value> {
        Ok(self
            .records
            .get(ident)
            .context("unknown advanced ACL entry")?
            .clone())
    }

    pub(super) fn hashes(&self) -> BTreeMap<Vec<u8>, [u8; 20]> {
        self.records
            .iter()
            .map(|(id, entry)| {
                (
                    id.clone(),
                    entry_digest(entry).expect("validated ACL record"),
                )
            })
            .collect()
    }

    pub(super) fn merged(&self, entries: &[Value], root: &X509Ref) -> Result<Self> {
        if entries.is_empty() {
            return Self::from_ordered(self.records.clone());
        }
        let update = Self::verified(entries, root)?;
        let mut records = self.records.clone();
        records.extend(update.records);
        Self::from_ordered(records)
    }

    pub(super) fn check_update(&self, actual: &Self) -> Result<()> {
        for (id, old) in &self.records {
            let replacement = actual
                .records
                .get(id)
                .context("advanced ACL update omitted a known entry")?;
            if old == replacement {
                continue;
            }
            let before = old.field("main")?;
            let after = replacement.field("main")?;
            ensure!(
                before.num("type")? == after.num("type")?
                    && (before.num("state")? == 1 || after.num("state")? == 2)
                    && (before.num("time")?, before.num("otime")?)
                        < (after.num("time")?, after.num("otime")?),
                "advanced ACL update is stale or changes the identity of a grant"
            );
        }
        Ok(())
    }

    pub(super) fn member(&self, user: &UserId) -> Option<&Value> {
        self.records
            .get(user.as_slice())
            .and_then(|record| record.get("main"))
    }

    pub(super) fn active(&self, user: &UserId) -> bool {
        self.member(user)
            .is_some_and(|entry| entry.num("state").ok() == Some(1))
    }

    fn grants<'a>(&'a self, user: &'a UserId) -> impl Iterator<Item = &'a Value> {
        self.records
            .values()
            .filter_map(|entry| entry.get("main"))
            .filter(move |entry| {
                entry.num("type").ok() == Some(2)
                    && entry.data("user").ok() == Some(user.as_slice())
            })
    }

    pub(super) fn active_grants<'a>(&'a self, user: &'a UserId) -> impl Iterator<Item = &'a Value> {
        self.grants(user)
            .filter(|entry| entry.num("state").ok() == Some(1))
    }

    pub(super) fn closed_signatures(&self, user: &UserId) -> BTreeSet<Vec<u8>> {
        let mut known = BTreeSet::new();
        for grant in self.grants(user) {
            if grant.num("state").ok() != Some(2) {
                continue;
            }
            if let Ok(items) = grant.field("valid_signatures").and_then(Value::list) {
                for item in items {
                    if let Ok(signature) = item.bytes() {
                        known.insert(signature.to_vec());
                    }
                }
            }
        }
        known
    }

    pub(super) fn write_since(&self, user: &UserId) -> Option<i64> {
        self.active(user)
            .then(|| {
                self.active_grants(user)
                    .filter_map(|entry| entry.num("time").ok())
                    .min()
            })
            .flatten()
    }

    pub(super) fn manifest_signer(
        &self,
        main: &Value,
        signature: &[u8],
    ) -> Result<(VerifyingKey, bool)> {
        let user = main.data("user")?.try_into()?;
        let member = self
            .member(&user)
            .context("unknown advanced manifest signer")?;
        let time = main.num("time")?;
        let active_member = self.active(&user);
        let authorized = self.grants(&user).any(|grant| {
            let active = grant.num("state").ok() == Some(1);
            active && active_member && grant.num("time").is_ok_and(|start| time >= start)
                || !active
                    && grant
                        .field("valid_signatures")
                        .and_then(Value::list)
                        .is_ok_and(|items| {
                            items
                                .iter()
                                .any(|item| item.bytes().ok() == Some(signature))
                        })
        });
        ensure!(
            authorized || active_member,
            "file has no matching advanced write grant"
        );
        Ok((
            VerifyingKey::from_bytes(member.field("public_keys")?.data("file")?.try_into()?)?,
            authorized,
        ))
    }

    pub(super) fn manifest_key(&self, main: &Value, signature: &[u8]) -> Result<VerifyingKey> {
        let (key, authorized) = self.manifest_signer(main, signature)?;
        ensure!(authorized, "file has no matching advanced write grant");
        Ok(key)
    }
}

pub(super) fn signed_record<const N: usize>(
    key: &PKeyRef<Private>,
    issuer: [u8; 40],
    peer: PeerId,
    kind: i64,
    state: i64,
    start: i64,
    previous: Option<&Value>,
    fields: [(&str, Value); N],
) -> Result<Value> {
    let (time, revision) = if let Some(previous) = previous {
        (
            start.max(previous.num("time")?),
            previous
                .num("otime")?
                .checked_add(1)
                .context("invalid ACL revision")?,
        )
    } else {
        (start, 1)
    };
    let mut main = dict([
        ("type", Value::Int(kind)),
        ("state", Value::Int(state)),
        ("owner", bytes(peer)),
        ("time", Value::Int(time)),
        ("otime", Value::Int(revision)),
    ]);
    for (name, value) in fields {
        main.put(name, value);
    }
    let mut signer = Signer::new(MessageDigest::sha256(), key)?;
    signer.set_rsa_padding(Padding::PKCS1_PSS)?;
    signer.set_rsa_pss_saltlen(RsaPssSaltlen::custom(20))?;
    signer.set_rsa_mgf1_md(MessageDigest::sha256())?;
    let signature = signer.sign_oneshot_to_vec(&encode(&main))?;
    Ok(dict([
        ("main", main),
        (
            "signature",
            dict([("issuer", bytes(issuer)), ("value", bytes(signature))]),
        ),
    ]))
}

fn verify_record<T: HasPublic>(entry: &Value, key: &PKeyRef<T>, issuer: &[u8; 40]) -> Result<()> {
    let main = entry.field("main")?;
    let signature = entry.field("signature")?;
    ensure!(
        signature.data("issuer")? == issuer && key.rsa()?.size() >= 256,
        "untrusted advanced ACL issuer"
    );
    let mut verifier = Verifier::new(MessageDigest::sha256(), key)?;
    verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
    verifier.set_rsa_pss_saltlen(RsaPssSaltlen::custom(20))?;
    verifier.set_rsa_mgf1_md(MessageDigest::sha256())?;
    ensure!(
        verifier.verify_oneshot(signature.data("value")?, &encode(main))?,
        "invalid signed ACL entry"
    );
    let state = main.num("state")?;
    ensure!(
        matches!(state, 1 | 2) && main.data("owner")?.len() == 20,
        "invalid advanced ACL entry state"
    );
    main.num("time")?;
    main.num("otime")?;
    match main.num("type")? {
        1 => {
            super::validate_identity(main.data("name")?, main.field("public_keys")?)?;
        }
        2 => {
            ensure!(
                main.data("id")?.len() == 8 && main.data("user")?.len() == 32,
                "invalid advanced write grant"
            );
            if let Some(signatures) = main.get("valid_signatures") {
                ensure!(
                    state == 2,
                    "active grants cannot retain historical signatures"
                );
                for signature in signatures.list()? {
                    ensure!(
                        signature.bytes()?.len() == 64,
                        "invalid historical manifest signature length"
                    );
                }
            }
        }
        3 => {
            let raw = main.data("cert")?;
            ensure!(
                (1..=8192).contains(&raw.len()),
                "invalid advanced ACL certificate size"
            );
            let cert = X509::from_der(raw)?;
            ensure!(
                cert.public_key()?.rsa()?.size() >= 256,
                "invalid advanced authority key"
            );
            certificate_id(cert.subject_name())?;
        }
        _ => bail!("invalid advanced ACL entry type"),
    }
    if let Some(hash) = entry.get("hash") {
        ensure!(
            hash.bytes()? == entry_digest(entry)?,
            "advanced ACL entry has the wrong digest"
        );
    }
    Ok(())
}
