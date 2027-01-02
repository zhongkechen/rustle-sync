// SPDX-License-Identifier: MPL-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use anyhow::{bail, ensure, Context, Result};
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::{RsaPssSaltlen, Signer as RsaSigner, Verifier};
use openssl::ssl::{Ssl, SslContextBuilder, SslMethod, SslStream, SslVerifyMode, SslVersion};
use openssl::x509::{X509VerifyResult, X509};
use sha3::{Digest, Keccak256};

use crate::bencode::{bytes, dict, encode, Value, MAX_RECORD};
use crate::crypto::{random, sha1};
use crate::wire::PeerId;

mod acl;
mod certificate;

// Check an entire ACL response: a peer may legitimately ask for every record.
fn check_acl_wire_size(records: Vec<Value>, limit: usize) -> Result<()> {
    let message = dict([("m", bytes(b"acl_entries")), ("list", Value::List(records))]);
    ensure!(
        encode(&message).len() <= limit,
        "advanced ACL exceeds the wire record limit"
    );
    Ok(())
}

pub(crate) use acl::{entry_digest, entry_id};
use acl::{signed_record, Acl};
use certificate::{certificate, certificate_id, parse_rsa, verify_access};

type UserId = [u8; 32];

pub(crate) fn keccak(data: &[u8]) -> UserId {
    Keccak256::digest(data).into()
}

#[derive(Clone)]
pub(crate) struct Invitation {
    pub(crate) share: [u8; 32],
    pub(crate) secret: [u8; 20],
}

impl Invitation {
    pub(crate) fn parse(link: &str) -> Result<Self> {
        ensure!(
            link.len() <= 8192,
            "advanced invitation exceeds the size limit"
        );
        let url = url::Url::parse(link)?;
        let fields = match url.scheme() {
            "https"
                if url.host_str() == Some("link.resilio.com")
                    && url.username().is_empty()
                    && url.password().is_none() =>
            {
                url.fragment().context("missing invitation fragment")?
            }
            "rslsync" | "btsync" => link
                .split_once("://")
                .context("invalid invitation")?
                .1
                .trim_start_matches(['?', '#']),
            _ => bail!("expected an advanced invitation"),
        };
        let mut values = BTreeMap::new();
        for (name, value) in url::form_urlencoded::parse(fields.as_bytes()).take(17) {
            ensure!(
                values.insert(name, value).is_none(),
                "duplicate advanced invitation field"
            );
        }
        ensure!(
            values.len() <= 16 && values.get("t").is_some_and(|value| value == "2"),
            "invalid advanced invitation fields"
        );
        let share = values.get("s").context("missing advanced share")?;
        let secret = values
            .get("i")
            .and_then(|value| value.strip_prefix('C'))
            .context("missing advanced invitation secret")?;
        Ok(Self {
            share: parse_base32(share)?,
            secret: parse_base32(secret)?,
        })
    }

    pub(crate) fn link(&self, name: &str) -> String {
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query
            .append_pair("f", name)
            .append_pair("t", "2")
            .append_pair("s", &BASE32_NOPAD.encode(&self.share))
            .append_pair("i", &format!("C{}", BASE32_NOPAD.encode(&self.secret)))
            .append_pair("v", "3.1")
            .append_pair("a", "2");
        format!("https://link.resilio.com/#{}", query.finish())
    }

    pub(crate) fn id(&self) -> [u8; 20] {
        sha1(&[&self.secret])
    }
}

fn denial_message(share: &[u8], invite_id: &[u8], user: &UserId) -> Vec<u8> {
    [
        b"rustle-sync advanced denial v1\0".as_slice(),
        share,
        invite_id,
        user.as_slice(),
    ]
    .concat()
}

pub(crate) fn verified_enrollment_denial(
    reply: &Value,
    share: &[u8],
    secret: &[u8],
    user: &UserId,
) -> Result<bool> {
    let message = reply.data("m")?;
    if message != b"denied"
        && !(message == b"access" && matches!(reply.data("status"), Ok(b"rejected")))
    {
        return Ok(false);
    }
    // An invitation-authenticated session does not prove owner authority.
    // Never fall back to an unsigned decision after failed verification.
    verify_denial(reply, share, secret, user)?;
    Ok(true)
}

/// This is only for a pending legacy invitation exchange, never advanced-pq.
pub(crate) fn legacy_enrollment_denial(
    reply: &Value,
    share: &[u8],
    secret: &[u8],
    user: &UserId,
) -> Result<bool> {
    // SRP authenticates possession of the invitation but not owner authority.
    // Match the exact proof-free legacy record. Extra fields, even empty
    // proof fields, must go through verification and cannot fall back.
    if reply.map()?.len() == 2
        && matches!(reply.data("m"), Ok(b"access"))
        && matches!(reply.data("status"), Ok(b"rejected"))
    {
        return Ok(true);
    }
    verified_enrollment_denial(reply, share, secret, user)
}

fn verify_denial(reply: &Value, share: &[u8], secret: &[u8], user: &UserId) -> Result<()> {
    let root = reply.data("root_cert")?;
    ensure!(
        keccak(root).as_slice() == share,
        "denial does not match the invited share"
    );
    let public = X509::from_der(root)?.public_key()?;
    let mut verifier = Verifier::new(MessageDigest::sha256(), &public)?;
    verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
    verifier.set_rsa_pss_saltlen(RsaPssSaltlen::custom(20))?;
    verifier.set_rsa_mgf1_md(MessageDigest::sha256())?;
    verifier.update(&denial_message(share, &sha1(&[secret]), user))?;
    ensure!(
        verifier.verify(reply.data("signature")?)?,
        "invalid enrollment denial signature"
    );
    Ok(())
}

fn parse_base32<const N: usize>(text: &str) -> Result<[u8; N]> {
    let value = BASE32_NOPAD.decode(text.as_bytes())?;
    ensure!(
        BASE32_NOPAD.encode(&value) == text,
        "invalid Base32 encoding"
    );
    value.try_into().ok().context("invalid Base32 length")
}

pub(crate) struct Identity {
    name: Vec<u8>,
    access: PKey<Private>,
    authority: PKey<Private>,
    file: SigningKey,
    pub(crate) user: UserId,
    keys: Value,
}

impl Identity {
    pub(crate) fn create(name: &[u8]) -> Result<Self> {
        Self::new(name, Rsa::generate(2048)?, Rsa::generate(2048)?, random())
    }

    pub(crate) fn load(data: &Value) -> Result<Self> {
        Self::new(
            data.data("name")?,
            Rsa::private_key_from_der(data.data("access")?)?,
            Rsa::private_key_from_der(data.data("authority")?)?,
            data.data("file")?.try_into()?,
        )
    }

    pub(crate) fn load_pkcs8(data: &Value) -> Result<Self> {
        let file = PKey::private_key_from_pem(data.data("file")?)?;
        ensure!(
            file.id() == openssl::pkey::Id::ED25519,
            "invalid stored Ed25519 signing key"
        );
        Self::new(
            data.data("name")?,
            PKey::private_key_from_pem(data.data("access")?)?.rsa()?,
            PKey::private_key_from_pem(data.data("authority")?)?.rsa()?,
            file.raw_private_key()?.as_slice().try_into()?,
        )
    }

    pub(crate) fn private_pkcs8(&self) -> Result<Value> {
        let file =
            PKey::private_key_from_raw_bytes(&self.file.to_bytes(), openssl::pkey::Id::ED25519)?;
        Ok(dict([
            ("name", bytes(&self.name)),
            ("access", bytes(self.access.private_key_to_pem_pkcs8()?)),
            (
                "authority",
                bytes(self.authority.private_key_to_pem_pkcs8()?),
            ),
            ("file", bytes(file.private_key_to_pem_pkcs8()?)),
        ]))
    }

    fn new(
        name: &[u8],
        access: Rsa<Private>,
        authority: Rsa<Private>,
        seed: [u8; 32],
    ) -> Result<Self> {
        let file = SigningKey::from_bytes(&seed);
        let keys = dict([
            ("access", bytes(access.public_key_to_der_pkcs1()?)),
            ("authority", bytes(authority.public_key_to_der_pkcs1()?)),
            ("file", bytes(file.verifying_key().to_bytes())),
        ]);
        let user = validate_identity(name, &keys)?;
        Ok(Self {
            name: name.to_vec(),
            access: PKey::from_rsa(access)?,
            authority: PKey::from_rsa(authority)?,
            file,
            user,
            keys,
        })
    }

    pub(crate) fn private(&self) -> Result<Value> {
        Ok(dict([
            ("name", bytes(&self.name)),
            ("access", bytes(self.access.rsa()?.private_key_to_der()?)),
            (
                "authority",
                bytes(self.authority.rsa()?.private_key_to_der()?),
            ),
            ("file", bytes(self.file.to_bytes())),
        ]))
    }

    pub(crate) fn public(&self) -> Value {
        dict([
            ("name", bytes(&self.name)),
            ("public_keys", self.keys.clone()),
        ])
    }

    pub(crate) fn denial(&self, root: &[u8], invite_id: &[u8], user: &UserId) -> Result<Value> {
        let mut signer = RsaSigner::new(MessageDigest::sha256(), &self.authority)?;
        signer.set_rsa_padding(Padding::PKCS1_PSS)?;
        signer.set_rsa_pss_saltlen(RsaPssSaltlen::custom(20))?;
        signer.set_rsa_mgf1_md(MessageDigest::sha256())?;
        signer.update(&denial_message(&keccak(root), invite_id, user))?;
        Ok(dict([
            ("m", bytes(b"denied")),
            ("root_cert", bytes(root)),
            ("signature", bytes(signer.sign_to_vec()?)),
        ]))
    }

    pub(crate) fn enroll_owner(&self, peer: PeerId) -> Result<Value> {
        let root = certificate(self.user, &self.authority, None, &self.authority, true)?;
        let issuer = certificate_id(root.subject_name())?;
        let access = certificate(self.user, &self.access, Some(&root), &self.authority, false)?;
        let acl = Acl::new([
            signed_record(
                &self.authority,
                issuer,
                peer,
                3,
                1,
                0,
                None,
                [("cert", bytes(root.to_der()?))],
            )?,
            signed_record(
                &self.authority,
                issuer,
                peer,
                1,
                1,
                0,
                None,
                [
                    ("name", bytes(&self.name)),
                    ("public_keys", self.keys.clone()),
                ],
            )?,
            signed_record(
                &self.authority,
                issuer,
                peer,
                2,
                1,
                0,
                None,
                [("id", bytes(random::<8>())), ("user", bytes(self.user))],
            )?,
        ])?;
        Ok(dict([
            ("root_cert", bytes(root.to_der()?)),
            ("access_cert", bytes(access.to_der()?)),
            ("acl", Value::List(acl.records())),
        ]))
    }
}

pub(crate) fn validate_identity(name: &[u8], keys: &Value) -> Result<UserId> {
    ensure!(
        (1..=1024).contains(&name.len()) && keys.map()?.len() == 3,
        "invalid advanced identity"
    );
    parse_rsa(keys.data("access")?)?;
    parse_rsa(keys.data("authority")?)?;
    VerifyingKey::from_bytes(keys.data("file")?.try_into()?)?;
    Ok(keccak(&encode(keys)))
}

const INVITE_POP_DOMAIN: &[u8] = b"rustle-advanced-invite-pop-v1";

pub(crate) fn invite_pop_message(
    share: &[u8],
    invite: &[u8],
    user: &UserId,
    binding: &[u8; 32],
) -> Result<Vec<u8>> {
    ensure!(
        share.len() == 32 && invite.len() == 20,
        "invalid invitation proof fields"
    );
    Ok(encode(&dict([
        ("binding", bytes(binding)),
        ("domain", bytes(INVITE_POP_DOMAIN)),
        ("invite", bytes(invite)),
        ("share", bytes(share)),
        ("user", bytes(user)),
    ])))
}

fn rsa_pss_sign(key: &PKey<Private>, message: &[u8]) -> Result<Vec<u8>> {
    let mut signer = RsaSigner::new(MessageDigest::sha256(), key)?;
    signer.set_rsa_padding(Padding::PKCS1_PSS)?;
    signer.set_rsa_pss_saltlen(RsaPssSaltlen::custom(20))?;
    signer.set_rsa_mgf1_md(MessageDigest::sha256())?;
    Ok(signer.sign_oneshot_to_vec(message)?)
}

fn rsa_pss_verify(
    key: &PKey<openssl::pkey::Public>,
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    let mut verifier = Verifier::new(MessageDigest::sha256(), key)?;
    verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
    verifier.set_rsa_pss_saltlen(RsaPssSaltlen::custom(20))?;
    verifier.set_rsa_mgf1_md(MessageDigest::sha256())?;
    ensure!(
        verifier.verify_oneshot(signature, message)?,
        "invitation proof of possession did not verify"
    );
    Ok(())
}

impl Identity {
    pub(crate) fn sign_invite_proof(
        &self,
        share: &[u8],
        invite: &[u8],
        binding: &[u8; 32],
    ) -> Result<Value> {
        let message = invite_pop_message(share, invite, &self.user, binding)?;
        Ok(dict([
            ("access", bytes(rsa_pss_sign(&self.access, &message)?)),
            ("authority", bytes(rsa_pss_sign(&self.authority, &message)?)),
            ("file", bytes(self.file.sign(&message).to_bytes())),
        ]))
    }
}

pub(crate) fn verify_invite_proof(
    keys: &Value,
    proof: &Value,
    share: &[u8],
    invite: &[u8],
    user: &UserId,
    binding: &[u8; 32],
) -> Result<()> {
    ensure!(
        proof.map()?.len() == 3,
        "invalid invitation proof of possession"
    );
    let message = invite_pop_message(share, invite, user, binding)?;
    rsa_pss_verify(
        &parse_rsa(keys.data("access")?)?,
        &message,
        proof.data("access")?,
    )?;
    rsa_pss_verify(
        &parse_rsa(keys.data("authority")?)?,
        &message,
        proof.data("authority")?,
    )?;
    VerifyingKey::from_bytes(keys.data("file")?.try_into()?)?
        .verify_strict(&message, &Signature::from_slice(proof.data("file")?)?)
        .context("invitation proof of possession did not verify")?;
    Ok(())
}

pub(crate) enum TlsRole {
    Client,
    Server(Arc<BTreeSet<Vec<u8>>>),
}

pub(crate) struct Advanced {
    pub(crate) share: [u8; 32],
    pub(crate) identity: Arc<Identity>,
    pub(crate) owner: UserId,
    root: X509,
    access: X509,
    storage: AclStorage,
    state: RwLock<(Acl, bool)>,
}

pub(crate) struct AclStorage {
    pub(crate) volume: PathBuf,
    pub(crate) folder: String,
}

impl Advanced {
    pub(crate) fn load(
        identity: Arc<Identity>,
        enrollment: &Value,
        pinned: Option<UserId>,
        storage: AclStorage,
        persisted: Option<(&[u8], bool)>,
    ) -> Result<Self> {
        let root_der = enrollment.data("root_cert")?;
        let share = keccak(root_der);
        ensure!(
            pinned.is_none_or(|pinned| pinned == share),
            "advanced enrollment root differs from invitation"
        );
        let root = X509::from_der(root_der)?;
        let access = X509::from_der(enrollment.data("access_cert")?)?;
        let owner = certificate_id(root.subject_name())?[..32].try_into()?;
        ensure!(
            verify_access(&root, &access)? == identity.user
                && access.public_key()?.public_eq(&identity.access),
            "advanced enrollment differs from local identity"
        );
        let original = Acl::verified(enrollment.field("acl")?.list()?, &root)?;
        ensure!(
            original.member(&identity.user).is_some(),
            "advanced enrollment omits the local identity"
        );
        let revoked = if let Some((hash, revoked)) = persisted {
            ensure!(
                original.hash == hash,
                "stored advanced ACL hash differs from its entries"
            );
            revoked
        } else {
            false
        };
        let state = (original, revoked);
        Ok(Self {
            share,
            identity,
            owner,
            root,
            access,
            storage,
            state: RwLock::new(state),
        })
    }

    fn save(&self, acl: &Acl, revoked: bool, approval: Option<(UserId, &[u8])>) -> Result<()> {
        crate::daemon::sqlite_store::SqliteStore::open(&self.storage.volume)?.put_advanced_acl(
            &self.storage.folder,
            Value::List(acl.records()),
            &acl.hash,
            revoked,
            approval,
        )
    }

    pub(crate) fn role(&self) -> &'static str {
        self.role_for(&self.identity.user)
    }

    pub(crate) fn role_for(&self, user: &UserId) -> &'static str {
        let state = self.state.read().unwrap();
        if self.owner == *user {
            "owner"
        } else if (state.1 && self.identity.user == *user) || !state.0.active(user) {
            "revoked"
        } else if state.0.write_since(user).is_some() {
            "write"
        } else {
            "read"
        }
    }

    pub(crate) fn mark_revoked(&self) -> Result<()> {
        let mut state = self.state.write().unwrap();
        self.save(&state.0, true, None)?;
        state.1 = true;
        Ok(())
    }

    pub(crate) fn can_write(&self) -> bool {
        matches!(self.role(), "owner" | "write")
    }

    pub(crate) fn write_since(&self) -> Option<i64> {
        let state = self.state.read().unwrap();
        (!state.1)
            .then(|| state.0.write_since(&self.identity.user))
            .flatten()
    }

    pub(crate) fn sign(&self, main: &mut Value) -> Result<Signature> {
        let since = self
            .write_since()
            .context("no local advanced write grant")?;
        ensure!(
            main.num("time")? >= since,
            "manifest predates the write grant"
        );
        main.put("user", bytes(self.identity.user));
        Ok(self.identity.file.sign(&encode(main)))
    }

    pub(crate) fn verify(&self, entry: &Value) -> Result<()> {
        let state = self.state.read().unwrap();
        let main = entry.field("main")?;
        let signature = entry.data("sig")?;
        let public = state.0.manifest_key(main, signature)?;
        public.verify_strict(&encode(main), &Signature::from_slice(signature)?)?;
        Ok(())
    }

    /// Authenticate a remote snapshot entry from an active member even if its
    /// write grant was removed or revoked. Returns `Ok(false)` only when the
    /// member is still active and the Ed25519 signature is valid; unknown or
    /// revoked signers and invalid signatures still fail.
    pub(crate) fn verify_allow_unauthorized(&self, entry: &Value) -> Result<bool> {
        let state = self.state.read().unwrap();
        let main = entry.field("main")?;
        let signature = entry.data("sig")?;
        let (public, authorized) = state.0.manifest_signer(main, signature)?;
        public.verify_strict(&encode(main), &Signature::from_slice(signature)?)?;
        Ok(authorized)
    }

    pub(crate) fn active(&self, user: &UserId) -> bool {
        self.state.read().unwrap().0.active(user)
    }

    pub(crate) fn records(&self) -> Vec<Value> {
        self.state.read().unwrap().0.records()
    }

    pub(crate) fn hash(&self) -> [u8; 20] {
        self.state.read().unwrap().0.hash
    }

    pub(crate) fn hashes(&self) -> BTreeMap<Vec<u8>, [u8; 20]> {
        self.state.read().unwrap().0.hashes()
    }

    pub(crate) fn entries(&self, ids: &[Value]) -> Result<Vec<Value>> {
        let state = self.state.read().unwrap();
        ids.iter().map(|id| state.0.record(id.bytes()?)).collect()
    }

    pub(crate) fn accept(&self, entries: &[Value], expected: Option<&[u8]>) -> Result<()> {
        let mut state = self.state.write().unwrap();
        let new = match expected {
            Some(hash) => {
                let new = Acl::verified(entries, &self.root)?;
                ensure!(
                    new.hash == hash,
                    "advanced ACL differs from the advertised digest"
                );
                new
            }
            None => state.0.merged(entries, &self.root)?,
        };
        if new.hash != state.0.hash {
            state.0.check_update(&new)?;
            self.save(&new, state.1, None)?;
            state.0 = new;
        }
        Ok(())
    }

    pub(crate) fn update_member(
        &self,
        peer: PeerId,
        user: UserId,
        role: &str,
        identity: Option<&Value>,
        prior: Vec<Value>,
    ) -> Result<Option<Vec<u8>>> {
        self.update_member_with_limit(peer, user, role, identity, prior, MAX_RECORD)
    }

    fn update_member_with_limit(
        &self,
        peer: PeerId,
        user: UserId,
        role: &str,
        identity: Option<&Value>,
        prior: Vec<Value>,
        wire_limit: usize,
    ) -> Result<Option<Vec<u8>>> {
        ensure!(
            self.owner == self.identity.user && self.owner != user,
            "advanced change requires the owner and a different member"
        );
        let mut state = self.state.write().unwrap();
        let previous = state.0.member(&user);
        let authority = &self.identity.authority;
        let issuer = certificate_id(self.root.subject_name())?;
        let mut records = Vec::new();
        if let Some(identity) = identity {
            let name = identity.data("name")?;
            let keys = identity.field("public_keys")?;
            ensure!(
                user == validate_identity(name, keys)? && role != "revoked",
                "invalid enrollment identity"
            );
            if previous.is_none() {
                records.push(signed_record(
                    authority,
                    issuer,
                    peer,
                    1,
                    1,
                    0,
                    None,
                    [("name", bytes(name)), ("public_keys", keys.clone())],
                )?);
            }
        }
        if let Some(previous) = previous {
            ensure!(
                previous.num("state")? == 1,
                "advanced member has been revoked"
            );
            if role == "revoked" {
                records.push(signed_record(
                    authority,
                    issuer,
                    peer,
                    1,
                    2,
                    crate::folder::now(),
                    Some(previous),
                    [
                        ("name", bytes(previous.data("name")?)),
                        ("public_keys", previous.field("public_keys")?.clone()),
                    ],
                )?);
            }
        } else {
            ensure!(identity.is_some(), "unknown advanced member");
        }
        let grants: Vec<_> = state.0.active_grants(&user).cloned().collect();
        if role == "write" && grants.is_empty() {
            records.push(signed_record(
                authority,
                issuer,
                peer,
                2,
                1,
                crate::folder::now(),
                None,
                [("id", bytes(random::<8>())), ("user", bytes(user))],
            )?);
        }
        let mut signatures = Vec::new();
        if role != "write" && !grants.is_empty() {
            let mut known = state.0.closed_signatures(&user);
            for signature in prior {
                let raw = signature.bytes()?.to_vec();
                if known.insert(raw) {
                    signatures.push(signature);
                }
            }
        }
        let access = identity
            .map(|identity| -> Result<_> {
                let public = parse_rsa(identity.field("public_keys")?.data("access")?)?;
                Ok(certificate(user, &public, Some(&self.root), authority, false)?.to_der()?)
            })
            .transpose()?;
        loop {
            let mut next_records = records.clone();
            if role != "write" {
                for grant in &grants {
                    next_records.push(signed_record(
                        authority,
                        issuer,
                        peer,
                        2,
                        2,
                        crate::folder::now(),
                        Some(grant),
                        [
                            ("id", bytes(grant.data("id")?)),
                            ("user", bytes(user)),
                            ("valid_signatures", Value::List(signatures.clone())),
                        ],
                    )?);
                }
            }
            let next = state.0.merged(&next_records, &self.root)?;
            match check_acl_wire_size(next.records(), wire_limit) {
                Ok(()) => {
                    state.0.check_update(&next)?;
                    self.save(&next, state.1, access.as_deref().map(|cert| (user, cert)))?;
                    state.0 = next;
                    return Ok(access);
                }
                Err(error) if !signatures.is_empty() => {
                    signatures.pop();
                    let _ = error;
                }
                Err(error) => return Err(error),
            }
        }
    }

    pub(crate) fn tls(
        &self,
        socket: TcpStream,
        role: TlsRole,
    ) -> Result<(SslStream<TcpStream>, UserId)> {
        let mut config = SslContextBuilder::new(SslMethod::tls())?;
        config.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        config.set_certificate(&self.access)?;
        config.set_private_key(&self.identity.access)?;
        config.check_private_key()?;
        config.cert_store_mut().add_cert(self.root.clone())?;
        let server = matches!(role, TlsRole::Server(_));
        let mode = SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT;
        config.set_verify(mode);
        if let TlsRole::Server(revoked) = role {
            // Older members expect a certificate_revoked alert during mutual
            // TLS. Only reject exact issuer-recorded leaves; never override
            // a verification failure or use the subject's display serial.
            config.set_verify_callback(mode, move |verified, ctx| {
                if !verified || ctx.error_depth() != 0 || revoked.is_empty() {
                    return verified;
                }
                let Some(der) = ctx.current_cert().and_then(|cert| cert.to_der().ok()) else {
                    return false;
                };
                if !revoked.contains(&der) {
                    return true;
                }
                // SAFETY: the binding supplies a valid X509 verification code.
                ctx.set_error(unsafe {
                    X509VerifyResult::from_raw(openssl_sys::X509_V_ERR_CERT_REVOKED)
                });
                false
            });
        }
        let ssl = Ssl::new(&config.build())?;
        let stream = if server {
            ssl.accept(socket)?
        } else {
            ssl.connect(socket)?
        };
        let peer = stream
            .ssl()
            .peer_certificate()
            .context("advanced peer has no access certificate")?;
        let user = verify_access(&self.root, &peer)?;
        let state = self.state.read().unwrap();
        let member = state
            .0
            .member(&user)
            .context("unknown advanced TLS identity")?;
        let key = parse_rsa(member.field("public_keys")?.data("access")?)?;
        ensure!(
            peer.public_key()?.public_eq(&key) && (server || state.0.active(&user)),
            "advanced TLS identity is unauthorized"
        );
        Ok((stream, user))
    }
}

#[cfg(test)]
pub(crate) fn test_owner(volume: PathBuf) -> Result<Advanced> {
    let identity = Arc::new(Identity::create(b"owner")?);
    let enrollment = identity.enroll_owner([1; 20])?;
    Advanced::load(
        identity,
        &enrollment,
        None,
        AclStorage {
            volume,
            folder: "share".into(),
        },
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::AccessRevoked;
    use std::io::Read;
    use std::net::TcpListener;
    use std::time::Duration;

    #[test]
    fn acl_wire_size_counts_the_complete_envelope() -> Result<()> {
        let records = vec![dict([("main", bytes(b"example"))])];
        let exact = encode(&dict([
            ("m", bytes(b"acl_entries")),
            ("list", Value::List(records.clone())),
        ]))
        .len();
        check_acl_wire_size(records.clone(), exact)?;
        assert!(check_acl_wire_size(records, exact - 1).is_err());
        Ok(())
    }

    #[test]
    fn wire_limit_blocks_untransportable_acl_updates() -> Result<()> {
        use rusqlite::{params, Connection};

        let volume = tempfile::tempdir()?;
        let owner = test_owner(volume.path().to_owned())?;
        let applicant = Identity::create(b"applicant")?;
        let identity = applicant.public();
        let before_hash = owner.hash();
        let before_records = owner.records();
        let before = encode(&dict([
            ("protocol", bytes("advanced")),
            ("version", Value::Int(1)),
            ("identity", owner.identity.private_pkcs8()?),
            ("owner", Value::Int(1)),
            ("root", bytes(owner.root.to_der()?)),
            ("access", bytes(owner.access.to_der()?)),
            (
                "acl",
                dict([
                    ("entries", Value::List(before_records.clone())),
                    ("hash", bytes(before_hash)),
                ]),
            ),
            (
                "members",
                Value::Dict([(applicant.user.to_vec(), identity.clone())].into()),
            ),
        ]));
        let db = Connection::open(volume.path().join("rustle-sync.sqlite3"))?;
        db.execute_batch(include_str!("daemon/storage_schema.sql"))?;
        db.execute("INSERT INTO folders VALUES ('share', '{}')", [])?;
        db.execute(
            "INSERT INTO advanced_shares VALUES ('share', ?1)",
            params![&before],
        )?;
        let read_acl = || -> rusqlite::Result<Vec<u8>> {
            db.query_row(
                "SELECT data FROM advanced_shares WHERE folder='share'",
                [],
                |row| row.get(0),
            )
        };

        let limit = encode(&dict([
            ("m", bytes(b"acl_entries")),
            ("list", Value::List(before_records.clone())),
        ]))
        .len();
        let rejection = owner
            .update_member_with_limit(
                [1; 20],
                applicant.user,
                "write",
                Some(&identity),
                vec![],
                limit,
            )
            .unwrap_err();
        assert!(rejection.to_string().contains("wire record limit"));
        assert_eq!(owner.hash(), before_hash);
        assert_eq!(owner.records(), before_records);
        assert_eq!(read_acl()?, before);
        assert!(owner
            .update_member([1; 20], applicant.user, "write", Some(&identity), vec![])?
            .is_some());
        assert_ne!(read_acl()?, before);
        assert_eq!(owner.role_for(&applicant.user), "write");

        let full_acl_len = || {
            encode(&dict([
                ("m", bytes(b"acl_entries")),
                ("list", Value::List(owner.records())),
            ]))
            .len()
        };
        for role in ["read", "revoked"] {
            let before = read_acl()?;
            let before_hash = owner.hash();
            let limit = full_acl_len();
            let rejection = owner
                .update_member_with_limit([1; 20], applicant.user, role, None, vec![], limit)
                .unwrap_err();
            assert!(rejection.to_string().contains("wire record limit"));
            assert_eq!(owner.hash(), before_hash);
            assert_eq!(read_acl()?, before);
            owner.update_member([1; 20], applicant.user, role, None, vec![])?;
            assert_eq!(owner.role_for(&applicant.user), role);
            assert_ne!(read_acl()?, before);
            check_acl_wire_size(owner.records(), MAX_RECORD)?;
            if role == "read" {
                owner.update_member([1; 20], applicant.user, "write", None, vec![])?;
            }
        }
        Ok(())
    }

    #[test]
    fn invite_proof_is_bound_to_the_tunnel_session() -> Result<()> {
        let applicant = Identity::create(b"applicant")?;
        let share = [7u8; 32];
        let invite = [9u8; 20];
        let binding = [3u8; 32];
        let proof = applicant.sign_invite_proof(&share, &invite, &binding)?;
        verify_invite_proof(
            applicant.public().field("public_keys")?,
            &proof,
            &share,
            &invite,
            &applicant.user,
            &binding,
        )?;
        assert!(verify_invite_proof(
            applicant.public().field("public_keys")?,
            &proof,
            &share,
            &invite,
            &applicant.user,
            &[4u8; 32],
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn large_history_revocation_caps_signatures_to_the_wire_limit() -> Result<()> {
        use rusqlite::Connection;

        let volume = tempfile::tempdir()?;
        let db = Connection::open(volume.path().join("rustle-sync.sqlite3"))?;
        db.execute_batch(include_str!("daemon/storage_schema.sql"))?;
        db.execute("INSERT INTO folders VALUES ('share', '{}')", [])?;
        db.execute(
            "INSERT INTO advanced_shares VALUES ('share', ?1)",
            rusqlite::params![encode(&dict([
                (
                    "acl",
                    dict([
                        ("entries", Value::List(Vec::new())),
                        ("hash", bytes([0u8; 20])),
                    ]),
                ),
                ("members", Value::Dict(Default::default())),
            ]))],
        )?;
        let owner = test_owner(volume.path().to_owned())?;
        let applicant = Identity::create(b"applicant")?;
        let identity = applicant.public();
        db.execute(
            "UPDATE advanced_shares SET data=?1 WHERE folder='share'",
            rusqlite::params![encode(&dict([
                ("protocol", bytes("advanced")),
                ("version", Value::Int(1)),
                ("identity", owner.identity.private_pkcs8()?),
                ("owner", Value::Int(1)),
                ("root", bytes(owner.root.to_der()?)),
                ("access", bytes(owner.access.to_der()?)),
                (
                    "acl",
                    dict([
                        ("entries", Value::List(owner.records())),
                        ("hash", bytes(owner.hash())),
                    ]),
                ),
                (
                    "members",
                    Value::Dict([(applicant.user.to_vec(), identity.clone())].into()),
                ),
            ]))],
        )?;
        owner.update_member([1; 20], applicant.user, "write", Some(&identity), vec![])?;
        let prior: Vec<_> = (0..80).map(|index| bytes(vec![index as u8; 64])).collect();
        let limit = encode(&dict([
            ("m", bytes(b"acl_entries")),
            ("list", Value::List(owner.records())),
        ]))
        .len()
            + 2500;
        owner.update_member_with_limit([1; 20], applicant.user, "revoked", None, prior, limit)?;
        check_acl_wire_size(owner.records(), limit)?;
        let closed = owner
            .records()
            .into_iter()
            .find(|entry| {
                entry
                    .field("main")
                    .ok()
                    .and_then(|main| main.num("type").ok())
                    == Some(2)
                    && entry
                        .field("main")
                        .ok()
                        .and_then(|main| main.data("user").ok())
                        == Some(applicant.user.as_slice())
                    && entry
                        .field("main")
                        .ok()
                        .and_then(|main| main.num("state").ok())
                        == Some(2)
            })
            .context("missing closed write grant")?;
        let signatures = closed.field("main")?.field("valid_signatures")?.list()?;
        assert!(signatures.len() < 80);
        assert!(!signatures.is_empty());
        Ok(())
    }

    #[test]
    fn enrollment_denial_envelope_decisions() -> Result<()> {
        let owner = Identity::create(b"owner")?;
        let applicant = Identity::create(b"applicant")?;
        let enrollment = owner.enroll_owner([1; 20])?;
        let root = enrollment.data("root_cert")?;
        let share = keccak(root);
        let secret = [b'a'; 20];
        let signed = owner.denial(root, &sha1(&[&secret]), &applicant.user)?;
        let cases = [
            ("native", "denied", "-", "valid", "true"),
            ("compat", "access", "rejected", "valid", "true"),
            ("unsigned", "access", "rejected", "missing", "error"),
            ("tampered", "access", "rejected", "invalid", "error"),
            (
                "wrong-invite",
                "access",
                "rejected",
                "wrong-invite",
                "error",
            ),
            (
                "wrong-member",
                "access",
                "rejected",
                "wrong-member",
                "error",
            ),
            ("wrong-share", "access", "rejected", "wrong-share", "error"),
            ("pending", "pending", "-", "missing", "false"),
            ("approved", "access", "approved", "valid", "false"),
            ("revoked", "access", "revoked", "valid", "false"),
        ];
        for (name, message, status, proof, expected) in cases {
            let mut response = if proof != "missing" {
                signed.clone()
            } else {
                dict([("m", bytes(b"placeholder"))])
            };
            response.put("m", bytes(message.as_bytes()));
            if status != "-" {
                response.put("status", bytes(status.as_bytes()));
            }
            if proof == "invalid" {
                let length = signed.data("signature")?.len();
                response.put("signature", bytes(&vec![b'x'; length]));
            }
            let share = if proof == "wrong-share" {
                [b'x'; 32]
            } else {
                share
            };
            let secret = if proof == "wrong-invite" {
                [b'b'; 20]
            } else {
                secret
            };
            let user = if proof == "wrong-member" {
                &owner.user
            } else {
                &applicant.user
            };
            let outcome = verified_enrollment_denial(&response, &share, &secret, user);
            if expected == "error" {
                assert!(outcome.is_err(), "{name}");
            } else {
                assert_eq!(outcome?, expected == "true", "{name}");
            }
        }
        Ok(())
    }

    #[test]
    fn legacy_unsigned_refusal_requires_exact_envelope() -> Result<()> {
        let vectors: std::collections::BTreeMap<String, String> =
            serde_json::from_str(include_str!("advanced-records.json"))?;
        let reply = crate::wire::decode_record(&hex::decode(&vectors["unsigned_rejected"])?)?;
        let (share, legacy_secret, applicant) = ([1; 32], [2; 20], [3; 32]);
        assert!(legacy_enrollment_denial(
            &reply,
            &share,
            &legacy_secret,
            &applicant
        )?);
        for field in ["root_cert", "signature", "access_cert", "acl", "unexpected"] {
            let mut extra = reply.clone();
            extra.put(field, bytes(b""));
            assert!(legacy_enrollment_denial(&extra, &share, &legacy_secret, &applicant).is_err());
        }
        let native = dict([("m", bytes(b"denied"))]);
        assert!(legacy_enrollment_denial(&native, &share, &legacy_secret, &applicant).is_err());
        Ok(())
    }

    #[test]
    fn revoked_leaf_reports_an_explicit_tls_alert() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let key = Arc::new(test_owner(dir.path().into())?);
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let client = TcpStream::connect(listener.local_addr()?)?;
        let (server, _) = listener.accept()?;
        for socket in [&client, &server] {
            socket.set_read_timeout(Some(Duration::from_secs(5)))?;
            socket.set_write_timeout(Some(Duration::from_secs(5)))?;
        }
        // Isolate TLS verification by presenting the same issued leaf on both
        // endpoints and revoking it only on the accepting side.
        let revoked = BTreeSet::from([key.access.to_der()?]);
        let verifier = Arc::clone(&key);
        let accept = std::thread::spawn(move || {
            verifier
                .tls(server, TlsRole::Server(Arc::new(revoked)))
                .is_err()
        });
        let (mut stream, user) = key.tls(client, TlsRole::Client)?;
        assert_eq!(user, key.owner);
        let error = stream.read_exact(&mut [0]).unwrap_err();
        assert!(accept.join().unwrap());
        assert!(AccessRevoked::reported(&error.into()));
        assert!(AccessRevoked::reported(&AccessRevoked.into()));
        assert!(!AccessRevoked::reported(
            &std::io::Error::from(std::io::ErrorKind::ConnectionReset).into()
        ));
        Ok(())
    }

    #[test]
    fn python_pkcs8_identity_preserves_authority_and_file_signing_key() -> Result<()> {
        let identity = Identity::create(b"shared storage fixture")?;
        let pem = identity.private_pkcs8()?;
        let loaded = Identity::load_pkcs8(&pem)?;
        assert_eq!(identity.user, loaded.user);
        assert_eq!(identity.public(), loaded.public());
        assert_eq!(identity.private()?, loaded.private()?);
        Ok(())
    }

    #[test]
    fn verify_allow_unauthorized_distinguishes_demoted_from_revoked_and_invalid() -> Result<()> {
        use rusqlite::Connection;

        let volume = tempfile::tempdir()?;
        let db = Connection::open(volume.path().join("rustle-sync.sqlite3"))?;
        db.execute_batch(include_str!("daemon/storage_schema.sql"))?;
        db.execute("INSERT INTO folders VALUES ('share', '{}')", [])?;
        let member_id = Identity::create(b"member")?;
        let outsider_id = Identity::create(b"outsider")?;
        let identity = member_id.public();
        let owner = test_owner(volume.path().to_owned())?;
        // Persist the real versioned owner record, including its authenticated ACL.
        db.execute(
            "INSERT INTO advanced_shares VALUES ('share', ?1)",
            rusqlite::params![encode(&dict([
                ("protocol", bytes("advanced")),
                ("version", Value::Int(1)),
                ("identity", owner.identity.private_pkcs8()?),
                ("owner", Value::Int(1)),
                ("root", bytes(owner.root.to_der()?)),
                ("access", bytes(owner.access.to_der()?)),
                (
                    "acl",
                    dict([
                        ("entries", Value::List(owner.records())),
                        ("hash", bytes(owner.hash())),
                    ]),
                ),
                (
                    "members",
                    Value::Dict([(member_id.user.to_vec(), identity.clone())].into()),
                ),
            ]))],
        )?;
        crate::daemon::sqlite_store::validate_advanced_rows(&db, volume.path())?;
        owner.update_member([1; 20], member_id.user, "read", Some(&identity), vec![])?;

        let sign = |who: &Identity, name: &[u8], time: i64| -> Result<Value> {
            let main = dict([
                ("path", Value::List(vec![bytes(name)])),
                ("user", bytes(who.user)),
                ("time", Value::Int(time)),
            ]);
            let sig = who.file.sign(&encode(&main)).to_bytes();
            Ok(dict([("main", main), ("sig", bytes(sig))]))
        };

        // Active read-only member, valid signature, no write grant:
        // strict verify rejects, verify_allow_unauthorized returns Ok(false).
        let demoted = sign(&member_id, b"demoted-local.txt", 100)?;
        assert!(owner.verify(&demoted).is_err());
        assert!(!owner.verify_allow_unauthorized(&demoted)?);

        // Tampered signature from active read-only member must still fail.
        let mut tampered = demoted.clone();
        let mut bad_sig = tampered.data("sig")?.to_vec();
        bad_sig[0] ^= 0xff;
        tampered.put("sig", bytes(bad_sig));
        assert!(owner.verify_allow_unauthorized(&tampered).is_err());

        // Unknown signer must still fail.
        let outsider = sign(&outsider_id, b"outsider.txt", 100)?;
        assert!(owner.verify_allow_unauthorized(&outsider).is_err());

        // Revoked member without write grant must still fail.
        owner.update_member([1; 20], member_id.user, "revoked", None, vec![])?;
        assert!(owner.verify_allow_unauthorized(&demoted).is_err());
        crate::daemon::sqlite_store::validate_advanced_rows(&db, volume.path())?;

        // Owner with active write grant returns Ok(true).
        let owned = sign(
            &owner.identity,
            b"demotion-barrier.txt",
            crate::folder::now() + 1,
        )?;
        assert!(owner.verify_allow_unauthorized(&owned)?);
        Ok(())
    }
}
