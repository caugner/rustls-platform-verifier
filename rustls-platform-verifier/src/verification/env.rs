//! Loading of extra root certificates from `SSL_CERT_FILE` and `SSL_CERT_DIR`.
//!
//! Mirrors the loading logic of `rustls-native-certs`. Used by the verifiers that don't
//! rely on it for the system store, where these roots are trusted in addition to the OS store.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::{env, fs};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

const ENV_CERT_FILE: &str = "SSL_CERT_FILE";
const ENV_CERT_DIR: &str = "SSL_CERT_DIR";

/// Loads the certificates named by `SSL_CERT_FILE` and `SSL_CERT_DIR`, logging any problems.
pub(super) fn load_env_roots() -> Vec<CertificateDer<'static>> {
    load_roots(
        env::var_os(ENV_CERT_FILE).as_deref(),
        env::var_os(ENV_CERT_DIR).as_deref(),
    )
}

/// Takes the values of `SSL_CERT_FILE` and `SSL_CERT_DIR`.
///
/// `dirs` is split on the platform path delimiter (`:` on Unix, `;` on Windows).
fn load_roots(file: Option<&OsStr>, dirs: Option<&OsStr>) -> Vec<CertificateDer<'static>> {
    let mut certs = Vec::new();

    if let Some(file) = file {
        load_pem_file(Path::new(file), &mut certs);
    }

    let dirs: Vec<PathBuf> = dirs
        .map(|dirs| {
            env::split_paths(dirs)
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        })
        .unwrap_or_default();
    for dir in &dirs {
        load_pem_dir(dir, &mut certs);
    }

    certs.sort_unstable_by(|a, b| a.as_ref().cmp(b.as_ref()));
    certs.dedup();
    certs
}

fn load_pem_dir(dir: &Path, certs: &mut Vec<CertificateDer<'static>>) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => {
            log::warn!(
                "Error reading {ENV_CERT_DIR} directory '{}': {err}",
                dir.display()
            );
            return;
        }
    };

    for entry in entries {
        let path = match entry {
            Ok(entry) => entry.path(),
            Err(err) => {
                log::warn!(
                    "Error reading {ENV_CERT_DIR} directory '{}': {err}",
                    dir.display()
                );
                continue;
            }
        };

        // Follow symlinks, as created by `openssl rehash`, and skip dangling ones and subdirectories.
        if fs::metadata(&path).is_ok_and(|m| m.is_file()) {
            load_pem_file(&path, certs);
        }
    }
}

fn load_pem_file(path: &Path, certs: &mut Vec<CertificateDer<'static>>) {
    let iter = match CertificateDer::pem_file_iter(path) {
        Ok(iter) => iter,
        Err(err) => {
            log::warn!(
                "Error reading certificates from '{}': {err}",
                path.display()
            );
            return;
        }
    };

    for result in iter {
        match result {
            Ok(cert) => certs.push(cert),
            Err(err) => log::warn!("Error parsing certificate in '{}': {err}", path.display()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;

    // Not a valid X.509 certificate, but valid PEM which is all the loader looks at.
    const PEM_A: &str = "-----BEGIN CERTIFICATE-----\nAAECAwQF\n-----END CERTIFICATE-----\n";
    const PEM_B: &str = "-----BEGIN CERTIFICATE-----\nBgcICQoL\n-----END CERTIFICATE-----\n";
    const DER_A: &[u8] = &[0, 1, 2, 3, 4, 5];
    const DER_B: &[u8] = &[6, 7, 8, 9, 10, 11];

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let path = env::temp_dir().join(format!("rpv-env-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn write(&self, name: &str, contents: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn ders<'a>(certs: &'a [CertificateDer<'static>]) -> Vec<&'a [u8]> {
        certs.iter().map(|c| c.as_ref()).collect()
    }

    #[test]
    fn unset() {
        assert!(load_roots(None, None).is_empty());
    }

    #[test]
    fn file() {
        let tmp = TempDir::new("file");
        let file = tmp.write("bundle.pem", &format!("{PEM_A}{PEM_B}"));
        let certs = load_roots(Some(file.as_os_str()), None);
        assert_eq!(ders(&certs), [DER_A, DER_B]);
    }

    #[test]
    fn dir() {
        let tmp = TempDir::new("dir");
        tmp.write("a.pem", PEM_A);
        tmp.write("b.pem", PEM_B);
        fs::create_dir(tmp.0.join("subdir")).unwrap();
        let certs = load_roots(None, Some(tmp.0.as_os_str()));
        assert_eq!(ders(&certs), [DER_A, DER_B]);
    }

    #[test]
    fn multiple_dirs_and_file_are_merged_and_deduplicated() {
        let tmp1 = TempDir::new("multi1");
        let tmp2 = TempDir::new("multi2");
        tmp1.write("a.pem", PEM_A);
        tmp2.write("a-copy.pem", PEM_A);
        tmp2.write("b.pem", PEM_B);
        let tmp3 = TempDir::new("multi-file");
        let file = tmp3.write("bundle.pem", PEM_A);
        let dirs = env::join_paths([&tmp1.0, &PathBuf::new(), &tmp2.0]).unwrap();
        let certs = load_roots(Some(file.as_os_str()), Some(&dirs));
        assert_eq!(ders(&certs), [DER_A, DER_B]);
    }

    struct Case {
        name: &'static str,
        file: Option<OsString>,
        dir: Option<OsString>,
    }

    #[test]
    fn unreadable_or_garbage_yields_nothing() {
        let tmp = TempDir::new("bad");
        let garbage = tmp.write("garbage.pem", "this is not a certificate\n");
        let truncated = tmp.write("truncated.pem", "-----BEGIN CERTIFICATE-----\nAAECAwQF\n");
        let missing = tmp.0.join("missing");

        let cases = [
            Case {
                name: "missing file",
                file: Some(missing.clone().into()),
                dir: None,
            },
            Case {
                name: "missing dir",
                file: None,
                dir: Some(missing.into()),
            },
            Case {
                name: "garbage file",
                file: Some(garbage.into()),
                dir: None,
            },
            Case {
                name: "truncated file",
                file: Some(truncated.into()),
                dir: None,
            },
            Case {
                name: "empty dir value",
                file: None,
                dir: Some(OsString::new()),
            },
        ];

        for case in cases {
            let certs = load_roots(case.file.as_deref(), case.dir.as_deref());
            assert!(certs.is_empty(), "{}", case.name);
        }
    }

    #[test]
    fn bad_input_does_not_hide_good_certs() {
        let tmp = TempDir::new("mixed");
        let file = tmp.write("bundle.pem", &format!("garbage\n{PEM_A}"));
        let missing = tmp.0.join("missing");
        let dirs = env::join_paths([missing, tmp.0.clone()]).unwrap();
        let certs = load_roots(Some(file.as_os_str()), Some(&dirs));
        assert_eq!(ders(&certs), [DER_A]);
    }
}
