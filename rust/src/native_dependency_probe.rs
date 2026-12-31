// SPDX-License-Identifier: MPL-2.0

//! Opt-in, development-only probe of the same OpenSSL and SQLite dependencies
//! used by the daemon. No user storage, real keys, or external connections.
use anyhow::{ensure, Context, Result};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::PKey,
    rsa::Rsa,
    ssl::{SslAcceptor, SslConnector, SslMethod, SslVersion},
    symm::{decrypt_aead, encrypt_aead, Cipher},
    x509::{extension::SubjectAlternativeName, X509NameBuilder, X509},
};
use rusqlite::{Connection, OpenFlags};
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    time::Duration,
};

#[cfg(windows)]
fn verify_static_module() -> Result<()> {
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleHandleExW, GetModuleHandleW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    };
    // Confirm the loaded dependency functions belong to this executable, not
    // DLLs found on the CI machine's developer PATH.
    unsafe {
        let executable = GetModuleHandleW(std::ptr::null());
        ensure!(!executable.is_null(), "GetModuleHandleW failed");
        for symbol in [
            openssl_sys::OpenSSL_version as *const (),
            rusqlite::ffi::sqlite3_libversion as *const (),
        ] {
            let mut module = std::ptr::null_mut();
            ensure!(
                GetModuleHandleExW(
                    GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                        | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                    symbol.cast(),
                    &mut module,
                ) != 0
                    && module == executable,
                "native dependency is not linked into the executable"
            );
        }
    }
    Ok(())
}

fn authenticated_encryption() -> Result<()> {
    let key = [0; 32];
    let nonce = [0; 12];
    let mut tag = [0; 16];
    let ciphertext = encrypt_aead(
        Cipher::aes_256_gcm(),
        &key,
        Some(&nonce),
        b"probe",
        b"rustle",
        &mut tag,
    )?;
    let plaintext = decrypt_aead(
        Cipher::aes_256_gcm(),
        &key,
        Some(&nonce),
        b"probe",
        &ciphertext,
        &tag,
    )?;
    ensure!(plaintext == b"rustle", "AES-GCM round-trip mismatch");
    tag[0] ^= 1;
    ensure!(
        decrypt_aead(
            Cipher::aes_256_gcm(),
            &key,
            Some(&nonce),
            b"probe",
            &ciphertext,
            &tag,
        )
        .is_err(),
        "AES-GCM accepted modified authentication tag"
    );
    Ok(())
}

fn tls_loopback() -> Result<()> {
    // A fresh self-signed test certificate, explicitly trusted by this probe's
    // client. Hostname and certificate verification remain enabled.
    let key = PKey::from_rsa(Rsa::generate(2048)?)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "localhost")?;
    let name = name.build();
    let mut certificate = X509::builder()?;
    certificate.set_version(2)?;
    let serial = BigNum::from_u32(1)?.to_asn1_integer()?;
    certificate.set_serial_number(&serial)?;
    certificate.set_subject_name(&name)?;
    certificate.set_issuer_name(&name)?;
    certificate.set_pubkey(&key)?;
    let not_before = Asn1Time::days_from_now(0)?;
    let not_after = Asn1Time::days_from_now(1)?;
    certificate.set_not_before(&not_before)?;
    certificate.set_not_after(&not_after)?;
    let extension = SubjectAlternativeName::new()
        .dns("localhost")
        .build(&certificate.x509v3_context(None, None))?;
    certificate.append_extension(extension)?;
    certificate.sign(&key, MessageDigest::sha256())?;
    let certificate = certificate.build();

    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
    acceptor.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    acceptor.set_certificate(&certificate)?;
    acceptor.set_private_key(&key)?;
    acceptor.check_private_key()?;
    let acceptor = acceptor.build();
    let mut connector = SslConnector::builder(SslMethod::tls_client())?;
    connector.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    connector.cert_store_mut().add_cert(certificate)?;
    let connector = connector.build();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let client = TcpStream::connect(listener.local_addr()?)?;
    let (server, _) = listener.accept()?;
    for stream in [&client, &server] {
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    }
    let worker = std::thread::spawn(move || -> Result<()> {
        let mut stream = acceptor.accept(server)?;
        let mut payload = [0; 6];
        stream.read_exact(&mut payload)?;
        ensure!(payload == *b"rustle", "TLS server payload mismatch");
        stream.write_all(b"ok")?;
        Ok(())
    });
    let client_result = (|| -> Result<()> {
        let mut stream = connector.connect("localhost", client)?;
        ensure!(
            matches!(
                stream.ssl().version2(),
                Some(SslVersion::TLS1_2 | SslVersion::TLS1_3)
            ),
            "unexpected TLS protocol"
        );
        stream.write_all(b"rustle")?;
        let mut response = [0; 2];
        stream.read_exact(&mut response)?;
        ensure!(response == *b"ok", "TLS client payload mismatch");
        Ok(())
    })();
    let server_result = worker
        .join()
        .map_err(|_| anyhow::anyhow!("TLS server panicked"))?;
    client_result.context("verified TLS client")?;
    server_result.context("verified TLS server")
}

fn sqlite_schema() -> Result<()> {
    let directory = tempfile::tempdir_in(".")?;
    let path = directory.path().join("state.sqlite3");
    {
        let connection = Connection::open(&path)?;
        connection.execute_batch(include_str!("daemon/storage_schema.sql"))?;
        connection.execute(
            "INSERT INTO settings(name, value) VALUES (?1, ?2)",
            ["native-deps-probe", "sqlite-ok"],
        )?;
    }
    let connection = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let actual: String = connection.query_row(
        "SELECT value FROM settings WHERE name = 'native-deps-probe'",
        [],
        |row| row.get(0),
    )?;
    ensure!(actual == "sqlite-ok", "SQLite reopen mismatch");
    let integrity: String = connection.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    ensure!(integrity == "ok", "SQLite integrity check failed");
    drop(connection);
    directory.close()?;
    Ok(())
}

pub(crate) fn run() -> Result<()> {
    #[cfg(windows)]
    verify_static_module()?;
    authenticated_encryption()?;
    tls_loopback()?;
    sqlite_schema()?;
    println!("OpenSSL: {}", openssl::version::version());
    println!("SQLite: {}", rusqlite::version());
    println!("Native dependency probe passed: authenticated encryption, verified TLS, SQLite schema/reopen");
    Ok(())
}
