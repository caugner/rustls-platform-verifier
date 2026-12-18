//! Verifies that roots from `SSL_CERT_FILE` / `SSL_CERT_DIR` are trusted by `Verifier::new`.
//!
//! This is its own test binary because it mutates process-wide environment variables.

#![cfg(not(any(target_os = "android", target_arch = "wasm32")))]

use std::sync::Arc;
use std::time::Duration;
use std::{env, fs};

use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, Error as TlsError};
use rustls_platform_verifier::Verifier;

const ROOT1: &[u8] = include_bytes!("../src/tests/verification_mock/root1.crt");
const ROOT1_INT1: &[u8] = include_bytes!("../src/tests/verification_mock/root1-int1.crt");
const EE_GOOD: &[u8] =
    include_bytes!("../src/tests/verification_mock/root1-int1-ee_example.com-good.crt");

#[test]
fn env_roots_are_trusted() {
    let dir = env::temp_dir().join(format!("rpv-env-roots-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("root1.pem");
    fs::write(&file, pem(ROOT1)).unwrap();

    // SAFETY: this is the only test in this binary, so no other thread reads the environment.
    unsafe {
        env::remove_var("SSL_CERT_FILE");
        env::remove_var("SSL_CERT_DIR");
    }
    assert_eq!(
        verify(),
        Err(TlsError::InvalidCertificate(
            CertificateError::UnknownIssuer
        )),
        "baseline: mock root must not be trusted without the env vars"
    );

    unsafe { env::set_var("SSL_CERT_FILE", &file) };
    assert_eq!(verify(), Ok(()), "SSL_CERT_FILE");

    unsafe {
        env::remove_var("SSL_CERT_FILE");
        env::set_var("SSL_CERT_DIR", &dir);
    }
    assert_eq!(verify(), Ok(()), "SSL_CERT_DIR");

    unsafe { env::remove_var("SSL_CERT_DIR") };
    let _ = fs::remove_dir_all(&dir);
}

fn verify() -> Result<(), TlsError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Verifier::new(provider)?;
    verifier
        .verify_server_cert(
            &CertificateDer::from(EE_GOOD),
            &[CertificateDer::from(ROOT1_INT1)],
            &ServerName::try_from("example.com").unwrap(),
            &[],
            // Same instant as the mock verification tests, within the test chain's validity.
            UnixTime::since_unix_epoch(Duration::from_secs(1_788_954_730)),
        )
        .map(|_| ())
}

fn pem(der: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for chunk in der.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | u32::from(b) << (16 - 8 * i));
        for i in 0..4 {
            b64.push(match i <= chunk.len() {
                true => char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]),
                false => '=',
            });
        }
    }
    let body: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        body.join("\n")
    )
}
