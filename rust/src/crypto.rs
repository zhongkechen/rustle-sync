// SPDX-License-Identifier: MPL-2.0

use aes::cipher::{
    block_padding::Pkcs7, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit,
};
use aes::Aes128;
use anyhow::{anyhow, bail, ensure, Context, Result};
use data_encoding::BASE32_NOPAD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
// SHA-1 and SHA-256 use digest 0.11; Keccak still uses digest 0.10.
use sha1::{Digest as DigestV11, Sha1};
use sha2::Sha256;
use sha3::{Digest as DigestV10, Keccak256};

use crate::bencode::{bytes, decode, dict, encode, int, Value};

pub(crate) type RelativePath = Vec<Vec<u8>>;

pub(crate) use crate::os_random::random;

/// Generate a new daemon or direct-client peer ID, not a share key or DHT ID.
pub(crate) fn generate_peer_id() -> [u8; 20] {
    let mut id = random::<20>();
    id[0] = 0x20;
    id
}

pub(crate) fn sha1(parts: &[&[u8]]) -> [u8; 20] {
    let mut digest = Sha1::new();
    for part in parts {
        digest.update(part);
    }
    digest.finalize().into()
}

fn keccak20(value: &[u8]) -> Vec<u8> {
    Keccak256::digest(value)[..20].to_vec()
}

pub(crate) struct ShareKey {
    pub(crate) text: String,
    pub(crate) kind: u8,
    pub(crate) share: Vec<u8>,
    pub(crate) password: Vec<u8>,
    pub(crate) signer: Option<SigningKey>,
    pub(crate) encryption: Option<[u8; 16]>,
    #[cfg(unix)]
    pub(crate) advanced: Option<std::sync::Arc<crate::advanced::Advanced>>,
}

impl ShareKey {
    pub(crate) fn parse(input: &str) -> Result<Self> {
        let text = input.trim().to_owned();
        let (&kind, encoded) = text.as_bytes().split_first().context("empty share key")?;
        let body = BASE32_NOPAD
            .decode(encoded)
            .context("invalid Base32 share key")?;
        let length = match kind {
            b'A' | b'B' | b'D' | b'F' | b'M' => 20,
            b'G' | b'H' => 32,
            b'E' => 36,
            _ => bail!("unsupported share key type"),
        };
        ensure!(body.len() == length, "invalid share key length");
        let signer = match kind {
            b'A' | b'D' | b'G' | b'M' => {
                let mut seed = [0; 32];
                seed[..body.len()].copy_from_slice(&body);
                Some(SigningKey::from_bytes(&seed))
            }
            _ => None,
        };
        let digest = |value: &[u8]| match kind {
            b'D' | b'E' | b'F' | b'M' => keccak20(value),
            b'G' | b'H' => Sha256::digest(value).to_vec(),
            _ => sha1(&[value]).to_vec(),
        };
        let password = match &signer {
            Some(signer) => digest(signer.verifying_key().as_bytes()),
            None => body[..if kind == b'E' { 20 } else { length }].to_vec(),
        };
        let encryption = match kind {
            b'D' | b'M' => Some(Keccak256::digest(&body)[..16].try_into().unwrap()),
            b'E' => Some(body[20..].try_into().unwrap()),
            _ => None,
        };
        Ok(Self {
            text,
            kind,
            share: digest(&password),
            password,
            signer,
            encryption,
            #[cfg(unix)]
            advanced: None,
        })
    }

    #[cfg(unix)]
    pub(crate) fn advanced(key: std::sync::Arc<crate::advanced::Advanced>) -> Self {
        Self {
            text: String::new(),
            kind: b'X',
            share: key.share.to_vec(),
            password: Vec::new(),
            signer: None,
            encryption: None,
            advanced: Some(key),
        }
    }

    pub(crate) fn can_write(&self) -> bool {
        #[cfg(unix)]
        if let Some(key) = &self.advanced {
            return self.signer.is_some() || key.can_write();
        }
        self.signer.is_some()
    }

    pub(crate) fn generate(version: Option<u8>, encrypted: Option<bool>) -> Result<Self> {
        match (version, encrypted) {
            (Some(2), None | Some(false)) | (None, Some(false)) => {
                Self::parse(&format!("A{}", BASE32_NOPAD.encode(&random::<20>())))
            }
            (Some(4), None | Some(false)) => {
                Self::parse(&format!("G{}", BASE32_NOPAD.encode(&random::<32>())))
            }
            (None, None | Some(true)) | (Some(3), _) => {
                Self::parse(&format!("D{}", BASE32_NOPAD.encode(&random::<20>())))
            }
            _ => bail!("incompatible version and encryption settings"),
        }
    }

    pub(crate) fn generate_master() -> Result<Self> {
        Self::parse(&format!("M{}", BASE32_NOPAD.encode(&random::<20>())))
    }

    pub(crate) fn read_key(&self) -> String {
        let kind = match self.kind {
            b'A' | b'B' => 'B',
            b'G' | b'H' => 'H',
            b'D' | b'E' | b'M' => 'E',
            _ => 'F',
        };
        let mut value = self.password.clone();
        if let Some(key) = self.encryption {
            value.extend(key);
        }
        format!("{kind}{}", BASE32_NOPAD.encode(&value))
    }

    pub(crate) fn cipher_key(&self) -> Option<String> {
        self.encrypted()
            .then(|| format!("F{}", BASE32_NOPAD.encode(&self.password)))
    }

    pub(crate) fn encrypted(&self) -> bool {
        matches!(self.kind, b'D' | b'E' | b'F' | b'M')
    }

    pub(crate) fn digest_size(&self) -> usize {
        #[cfg(unix)]
        if self.advanced.is_some() {
            return 20;
        }
        self.share.len()
    }

    pub(crate) fn hash(&self, data: &[u8]) -> Vec<u8> {
        if self.digest_size() == 32 {
            Sha256::digest(data).to_vec()
        } else {
            sha1(&[data]).to_vec()
        }
    }

    pub(crate) fn verify_public(&self, public: &[u8]) -> Option<VerifyingKey> {
        let data: &[u8; 32] = public.try_into().ok()?;
        let password = if self.encrypted() {
            keccak20(data)
        } else {
            self.hash(data)
        };
        if password != self.password {
            return None;
        }
        VerifyingKey::from_bytes(data).ok()
    }

    fn signed_payload(&self, main: &Value) -> Vec<u8> {
        let raw = encode(main);
        if self.digest_size() == 32 {
            raw
        } else {
            self.hash(&raw)
        }
    }

    pub(crate) fn sign(&self, logical: Value) -> Result<Value> {
        let mut main = if let Some(key) = self.encryption {
            encrypt_main(logical, &key)?
        } else {
            logical
        };
        let signature = self.sign_manifest(&mut main)?;
        let have = if main.num("state")? == 1 {
            main.number_or("npieces", 0)?
        } else {
            0
        };
        let mut entry = dict([("main", main), ("sig", bytes(signature.to_bytes()))]);
        if have > 0 {
            entry.put("have", Value::Int(have));
        }
        Ok(entry)
    }

    fn sign_manifest(&self, main: &mut Value) -> Result<Signature> {
        #[cfg(unix)]
        if let Some(advanced) = &self.advanced {
            return advanced.sign(main);
        }
        Ok(self
            .signer
            .as_ref()
            .context("share is read-only")?
            .sign(&self.signed_payload(main)))
    }

    pub(crate) fn verify(&self, public: &VerifyingKey, entry: &Value) -> Result<()> {
        public.verify(
            &self.signed_payload(entry.field("main")?),
            &Signature::from_slice(entry.data("sig")?)?,
        )?;
        Ok(())
    }

    pub(crate) fn verify_entry(&self, public: Option<&VerifyingKey>, entry: &Value) -> Result<()> {
        #[cfg(unix)]
        if let Some(advanced) = &self.advanced {
            return advanced.verify(entry);
        }
        self.verify(
            public.context("missing authorized public key for manifest")?,
            entry,
        )
    }

    pub(crate) fn wire_path(&self, path: &RelativePath) -> RelativePath {
        self.encryption
            .as_ref()
            .map_or_else(|| path.clone(), |key| encrypt_path(path, key))
    }

    pub(crate) fn logical(&self, main: &Value) -> Result<Value> {
        self.encryption
            .as_ref()
            .map_or_else(|| Ok(main.clone()), |key| decrypt_main(main, key))
    }
}

/// Opaque sidecar for a signed type-5 wire path on an F replica. The
/// attribute's parent is a regular file, so the wire path cannot be used
/// as a filesystem path. Hash only the already encrypted path.
pub(crate) fn ciphertext_stream_path(path: &RelativePath) -> RelativePath {
    vec![
        b".sync".to_vec(),
        b"EncryptedStreams".to_vec(),
        hex::encode(<Sha256 as DigestV11>::digest(encode(&path_value(path)))).into_bytes(),
    ]
}

pub(crate) fn path_value(path: &RelativePath) -> Value {
    Value::List(path.iter().map(bytes).collect())
}

pub(crate) fn read_path(value: &Value) -> Result<RelativePath> {
    let parts = value.list()?;
    ensure!((1..=32).contains(&parts.len()), "invalid path depth");
    parts
        .iter()
        .map(|part| {
            let name = part.bytes()?;
            ensure!(safe_component(name), "unsafe path component");
            Ok(name.to_vec())
        })
        .collect()
}

pub(crate) fn safe_component(name: &[u8]) -> bool {
    !name.is_empty()
        && !matches!(name, b"." | b"..")
        && !name.iter().any(|byte| matches!(byte, b'/' | b'\\' | 0))
}

pub(crate) fn safe_link(target: &[u8]) -> bool {
    !target.is_empty()
        && target.len() <= 4096
        && !target.starts_with(b"/")
        && !target.iter().any(|byte| matches!(byte, b'\\' | 0))
}

/// Resolve a link relative to its parent without opening any filesystem entry.
pub(crate) fn link_destination(link: &[Vec<u8>], target: &[u8]) -> Option<RelativePath> {
    if !safe_link(target) {
        return None;
    }
    let (_, parent) = link.split_last()?;
    let mut result = parent.to_vec();
    let mut named_component = false;
    for part in target.split(|byte| *byte == b'/') {
        match part {
            b"" | b"." => {}
            // Only ascend the actual link parent; a named component can become
            // a symbolic link later and change the meaning of a following "..".
            b".." if !named_component => {
                result.pop()?;
            }
            b".." => return None,
            _ => {
                named_component = true;
                result.push(part.to_vec());
            }
        }
    }
    (result.len() <= 32).then_some(result)
}

type Key = [u8; 16];

fn iv8(raw: &[u8]) -> Key {
    let mut iv = [0; 16];
    iv[..8].copy_from_slice(raw);
    iv
}

fn encrypt_cbc(data: &[u8], key: &Key, iv: &Key) -> Vec<u8> {
    cbc::Encryptor::<Aes128>::new(key.into(), iv.into()).encrypt_padded_vec::<Pkcs7>(data)
}

fn decrypt_cbc(data: &[u8], key: &Key, iv: &Key) -> Result<Vec<u8>> {
    cbc::Decryptor::<Aes128>::new(key.into(), iv.into())
        .decrypt_padded_vec::<Pkcs7>(data)
        .map_err(|_| anyhow!("invalid encrypted metadata"))
}

fn encrypt_path(path: &RelativePath, key: &Key) -> RelativePath {
    let initial = sha1(&[&path[0], key]);
    let mut iv = iv8(&initial[..8]);
    let mut output = Vec::with_capacity(path.len());
    for (index, part) in path.iter().enumerate() {
        let encrypted = encrypt_cbc(part, key, &iv);
        iv.copy_from_slice(&encrypted[encrypted.len() - 16..]);
        let name = if index == 0 {
            [&initial[..8], &encrypted].concat()
        } else {
            encrypted
        };
        output.push(BASE32_NOPAD.encode(&name).into_bytes());
    }
    output
}

pub(crate) fn decrypt_path(path: &RelativePath, key: &Key) -> Result<RelativePath> {
    let mut iv = [0; 16];
    let mut output = Vec::with_capacity(path.len());
    for (index, part) in path.iter().enumerate() {
        let decoded = BASE32_NOPAD.decode(part)?;
        let data = if index == 0 {
            ensure!(decoded.len() >= 24, "truncated encrypted path");
            iv = iv8(&decoded[..8]);
            &decoded[8..]
        } else {
            &decoded[..]
        };
        ensure!(
            data.len() >= 16 && data.len() % 16 == 0,
            "invalid encrypted path"
        );
        let name = decrypt_cbc(data, key, &iv)?;
        if index == 0 {
            ensure!(
                sha1(&[&name, key])[..8] == decoded[..8],
                "encrypted path IV mismatch"
            );
        }
        ensure!(safe_component(&name), "unsafe decrypted path");
        iv.copy_from_slice(&data[data.len() - 16..]);
        output.push(name);
    }
    Ok(output)
}

fn copy_fields(from: &Value, to: &mut Value, keys: &[&str]) {
    for key in keys {
        if let Some(value) = from.get(key) {
            to.put(key, value.clone());
        }
    }
}

pub(crate) fn encrypt_main(logical: Value, key: &Key) -> Result<Value> {
    let kind = logical.num("type")?;
    let mut inner = dict([("type", Value::Int(kind))]);
    copy_fields(&logical, &mut inner, &["write_times"]);
    match kind {
        1 => copy_fields(&logical, &mut inner, &["mtime", "perm", "acl"]),
        2 => copy_fields(&logical, &mut inner, &["perm", "acl"]),
        3 => copy_fields(&logical, &mut inner, &["link", "acl"]),
        5 => {}
        _ => bail!("unsupported manifest type"),
    }
    let raw = encode(&inner);
    let time = (logical.num("time")? as u32).to_le_bytes();
    let digest = sha1(&[&raw, &time, key]);
    let encrypted = encrypt_cbc(&raw, key, &iv8(&digest[..8]));
    let path = encrypt_path(&read_path(logical.field("path")?)?, key);
    let mut outer = dict([
        ("epart", bytes([&digest[..8], &encrypted].concat())),
        ("path", path_value(&path)),
        ("type", Value::Int(if kind == 3 { 1 } else { kind })),
    ]);
    copy_fields(&logical, &mut outer, &["otime", "owner", "state", "time"]);
    if kind != 5 {
        outer.put("perm", int(0o644));
    }
    match kind {
        1 | 5 => copy_fields(&logical, &mut outer, &["size", "hash", "npieces"]),
        3 => outer.put("size", int(0)),
        _ => {}
    }
    Ok(outer)
}

pub(crate) fn decrypt_main(wire: &Value, key: &Key) -> Result<Value> {
    let path = decrypt_path(&read_path(wire.field("path")?)?, key)?;
    let inner = decrypt_epart(wire.data("epart")?, wire.num("time")? as u32, key)?;
    let kind = inner.num("type")?;
    ensure!(
        matches!(kind, 1 | 2 | 3 | 5) && wire.num("type")? == if kind == 3 { 1 } else { kind },
        "inconsistent encrypted manifest type"
    );
    let mut logical = dict([("path", path_value(&path)), ("type", Value::Int(kind))]);
    copy_fields(wire, &mut logical, &["otime", "owner", "state", "time"]);
    if matches!(kind, 1 | 5) {
        copy_fields(wire, &mut logical, &["hash", "npieces", "size"]);
    }
    copy_fields(
        &inner,
        &mut logical,
        &["write_times", "perm", "mtime", "link"],
    );
    if matches!(kind, 1 | 2 | 3) {
        copy_fields(&inner, &mut logical, &["acl"]);
    }
    Ok(logical)
}

pub(crate) fn decrypt_epart(encrypted: &[u8], time: u32, key: &Key) -> Result<Value> {
    ensure!(encrypted.len() >= 24, "truncated encrypted manifest");
    let raw = decrypt_cbc(&encrypted[8..], key, &iv8(&encrypted[..8]))?;
    ensure!(
        sha1(&[&raw, &time.to_le_bytes(), key])[..8] == encrypted[..8],
        "encrypted manifest IV mismatch"
    );
    let value = decode(&raw)?;
    value.map()?;
    Ok(value)
}

/// XOR a slice with the piece's counter stream. The wire format increments the
/// absolute offset by 16 and XORs it into the low half of a SHA-1-derived nonce.
pub(crate) fn crypt_piece(data: &mut [u8], key: &Key, digest: &[u8], offset: u64, start: usize) {
    use aes::cipher::KeyInit;
    let cipher = Aes128::new(key.into());
    let nonce = sha1(&[key, digest, &offset.to_le_bytes()]);
    let nonce = u128::from_le_bytes(nonce[..16].try_into().unwrap());
    let mut position = start;
    let mut data = data;
    while !data.is_empty() {
        let skip = position % 16;
        let counter = offset + (position - skip) as u64;
        let mut stream = (nonce ^ u128::from(counter)).to_le_bytes().into();
        cipher.encrypt_block(&mut stream);
        let size = data.len().min(16 - skip);
        for (byte, mask) in data[..size].iter_mut().zip(&stream[skip..skip + size]) {
            *byte ^= mask;
        }
        data = &mut data[size..];
        position += size;
    }
}

pub(crate) fn encrypt_piece_hashes(hashes: &[u8], key: &Key) -> Vec<u8> {
    let pad = 16 - hashes.len() % 16;
    let padding = [pad as u8; 16];
    let digest = sha1(&[hashes, &padding[..pad], key]);
    let iv: Key = digest[..16].try_into().unwrap();
    [&iv[..], &encrypt_cbc(hashes, key, &iv)].concat()
}

pub(crate) fn decrypt_piece_hashes(info: &Value, key: &Key) -> Result<Vec<u8>> {
    let encrypted = info.data("epieces")?;
    ensure!(encrypted.len() >= 32, "truncated encrypted piece hashes");
    let iv: Key = encrypted[..16].try_into().unwrap();
    let hashes = decrypt_cbc(&encrypted[16..], key, &iv)?;
    ensure!(
        hashes.len() == info.data("pieces")?.len()
            && encrypt_piece_hashes(&hashes, key)[..16] == iv,
        "encrypted piece hashes did not verify"
    );
    Ok(hashes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_families_match_reference_vectors() {
        assert_eq!(
            hex::encode(sha1(&[b"a", b"bc"])),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex::encode(Sha256::digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex::encode(keccak20(b"abc")),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e3"
        );
    }

    #[test]
    fn aes_cbc_matches_pkcs7_reference_vector() {
        let key = std::array::from_fn(|i| i as u8);
        let iv = std::array::from_fn(|i| 0x10 + i as u8);
        let plaintext = b"0123456789abcdef";
        let ciphertext =
            hex::decode("eb9e5ba41b902db8252982aa1a23f4be50c761ee882c090360eb92688653635f")
                .unwrap();
        assert_eq!(encrypt_cbc(plaintext, &key, &iv), ciphertext);
        assert_eq!(decrypt_cbc(&ciphertext, &key, &iv).unwrap(), plaintext);
        assert!(decrypt_cbc(&ciphertext[..31], &key, &iv).is_err());
    }

    #[test]
    fn link_destination_starts_at_the_link_parent() {
        let link = vec![b"nested".to_vec(), b"alias".to_vec()];
        assert_eq!(
            link_destination(&link, b"./../notes.txt"),
            Some(vec![b"notes.txt".to_vec()])
        );
        assert_eq!(link_destination(&link, b".."), Some(vec![]));
        assert!(link_destination(&link[1..], b"..").is_none());
        assert!(link_destination(&link, b"named/..").is_none());
        assert!(link_destination(&link, b"has\\separator").is_none());
        assert!(link_destination(&link, b"/").is_none());
    }

    #[test]
    fn standard_signed_manifests_verify_and_reject_modified_entries() {
        for version in [2, 4] {
            let owner = ShareKey::generate(Some(version), None).unwrap();
            let reader = ShareKey::parse(&owner.read_key()).unwrap();
            let public = owner.signer.as_ref().unwrap().verifying_key();
            let main = dict([
                ("path", Value::List(vec![bytes("fixture")])),
                ("state", int(1)),
                ("npieces", int(1)),
                ("size", int(7)),
            ]);
            let entry = owner.sign(main.clone()).unwrap();
            let entry = decode(&encode(&entry)).unwrap();
            assert!(owner.can_write());
            assert!(!reader.can_write());
            assert!(reader.sign(main.clone()).is_err());
            assert!(reader.verify_entry(None, &entry).is_err());
            let authorized = reader.verify_public(public.as_bytes()).unwrap();
            reader.verify_entry(Some(&authorized), &entry).unwrap();
            let mut modified = entry.clone();
            let mut changed = modified.field("main").unwrap().clone();
            changed.put("size", int(8));
            modified.put("main", changed);
            assert!(reader.verify_entry(Some(&authorized), &modified).is_err());
        }
    }

    #[test]
    fn key_roles_share_the_same_credentials() {
        for version in [2, 3, 4] {
            let owner = ShareKey::generate(Some(version), None).unwrap();
            let reader = ShareKey::parse(&owner.read_key()).unwrap();
            let public = owner.signer.as_ref().unwrap().verifying_key();
            assert_eq!(reader.share, owner.share);
            assert_eq!(reader.verify_public(public.as_bytes()), Some(public));
            assert!(reader.signer.is_none());
        }
    }
}
