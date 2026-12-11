// SPDX-License-Identifier: MPL-2.0

use std::cmp::Ordering;

use anyhow::{ensure, Context, Result};
use data_encoding::BASE32_NOPAD;
use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, PKey, PKeyRef, Private, Public};
use openssl::rsa::Rsa;
use openssl::x509::extension::{AuthorityKeyIdentifier, BasicConstraints, SubjectKeyIdentifier};
use openssl::x509::{X509Name, X509NameRef, X509Ref, X509};

use super::{parse_base32, UserId};
use crate::crypto::random;

pub(super) fn parse_rsa(raw: &[u8]) -> Result<PKey<Public>> {
    ensure!(
        (1..=4096).contains(&raw.len()),
        "invalid RSA public key length"
    );
    let key = Rsa::public_key_from_der_pkcs1(raw)?;
    ensure!(
        key.size() >= 256 && key.public_key_to_der_pkcs1()? == raw,
        "invalid RSA public key"
    );
    Ok(PKey::from_rsa(key)?)
}

pub(super) fn certificate_id(name: &X509NameRef) -> Result<[u8; 40]> {
    let value = |kind| -> Result<String> {
        let mut entries = name.entries_by_nid(kind);
        let value = entries
            .next()
            .context("missing certificate identity")?
            .data()
            .to_string()?;
        ensure!(entries.next().is_none(), "ambiguous certificate identity");
        Ok(value)
    };
    let user = parse_base32::<32>(&value(Nid::COMMONNAME)?)?;
    let text = value(Nid::SERIALNUMBER)?;
    ensure!(
        (1..=20).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid certificate name serial"
    );
    let mut id = [0; 40];
    id[..32].copy_from_slice(&user);
    id[32..].copy_from_slice(&text.parse::<u64>()?.to_be_bytes());
    Ok(id)
}

pub(super) fn certificate<T: HasPublic>(
    user: UserId,
    public: &PKeyRef<T>,
    issuer: Option<&X509Ref>,
    private: &PKeyRef<Private>,
    ca: bool,
) -> Result<X509> {
    let mut name = X509Name::builder()?;
    name.append_entry_by_nid(Nid::COMMONNAME, &BASE32_NOPAD.encode(&user))?;
    let serial = (u64::from_be_bytes(random()) % (i64::MAX as u64)) + 1;
    name.append_entry_by_nid(Nid::SERIALNUMBER, &serial.to_string())?;
    let name = name.build();
    let mut serial = BigNum::new()?;
    serial.rand(159, MsbOption::MAYBE_ZERO, false)?;
    let serial = serial.to_asn1_integer()?;
    let before = Asn1Time::from_unix(crate::folder::now() - 600)?;
    let after = Asn1Time::days_from_now(3650)?;
    let mut cert = X509::builder()?;
    cert.set_version(2)?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(issuer.map_or(&*name, X509Ref::subject_name))?;
    cert.set_pubkey(public)?;
    cert.set_serial_number(&serial)?;
    cert.set_not_before(&before)?;
    cert.set_not_after(&after)?;
    let mut constraints = BasicConstraints::new();
    constraints.critical();
    if ca {
        constraints.ca();
    }
    cert.append_extension(constraints.build()?)?;
    let subject_key = SubjectKeyIdentifier::new().build(&cert.x509v3_context(issuer, None))?;
    cert.append_extension(subject_key)?;
    let authority_key = AuthorityKeyIdentifier::new()
        .keyid(true)
        .build(&cert.x509v3_context(issuer, None))?;
    cert.append_extension(authority_key)?;
    cert.sign(private, MessageDigest::sha256())?;
    Ok(cert.build())
}

pub(super) fn verify_access(root: &X509Ref, access: &X509Ref) -> Result<UserId> {
    let key = root.public_key()?;
    ensure!(
        key.rsa()?.size() >= 256 && access.public_key()?.rsa()?.size() >= 256,
        "invalid advanced certificate public key"
    );
    ensure!(
        access.issuer_name().try_cmp(root.subject_name())? == Ordering::Equal
            && access.verify(&key)?,
        "access certificate was not issued by the pinned root"
    );
    Ok(certificate_id(access.subject_name())?[..32].try_into()?)
}
