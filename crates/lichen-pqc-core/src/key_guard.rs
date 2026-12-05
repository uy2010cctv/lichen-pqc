use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroize;

pub const BROWSER_HYGIENE_DISCLAIMER: &str = "Browser/Extension honesty note: LichenPQC immediately wipes Rust memory buffers via zeroize and clears DOM inputs without storing or transmitting data, but OS clipboard history, IME caches, and JavaScript V8 heap strings cannot be physically zeroized by any web page or browser extension. For maximum key hygiene, run the native air-gapped lichen-pqc CLI.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
#[error("KEY GUARD TRIGGERED ({kind}): {message}")]
pub struct KeyGuardBlock {
    pub kind: String,
    pub message: String,
    pub platform_boundary_note: String,
}

const PRIVATE_KEY_MARKERS: &[(&str, &str)] = &[
    (
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "OpenSSH Private Key",
    ),
    (
        "-----BEGIN PGP PRIVATE KEY BLOCK-----",
        "OpenPGP / GPG Private Key Block",
    ),
    (
        "-----BEGIN ENCRYPTED PRIVATE KEY-----",
        "PKCS#8 Encrypted Private Key",
    ),
    ("-----BEGIN PRIVATE KEY-----", "PKCS#8 Private Key"),
    ("-----BEGIN RSA PRIVATE KEY-----", "PEM RSA Private Key"),
    ("-----BEGIN EC PRIVATE KEY-----", "PEM EC Private Key"),
    ("-----BEGIN DSA PRIVATE KEY-----", "PEM DSA Private Key"),
    (
        "-----BEGIN SSH2 ENCRYPTED PRIVATE KEY-----",
        "SSH2 Private Key",
    ),
];

/// Inspects text without mutating it. Returns `Some(KeyGuardBlock)` if private key material is detected.
pub fn inspect_for_private_key(input: &str) -> Option<KeyGuardBlock> {
    let upper = input.to_ascii_uppercase();

    for (marker, kind) in PRIVATE_KEY_MARKERS {
        if upper.contains(marker) {
            return Some(KeyGuardBlock {
                kind: (*kind).to_string(),
                message: format!(
                    "Detected {} material. LichenPQC is strictly public-asset only and refuses to parse private keys. Provide only public certificates (.pem/.crt), public SSH keys (.pub / ssh-add -L), or ASCII-armored PGP public keys.",
                    kind
                ),
                platform_boundary_note: BROWSER_HYGIENE_DISCLAIMER.to_string(),
            });
        }
    }

    // Generic BEGIN ... PRIVATE KEY catch-all
    if upper.contains("-----BEGIN ") && upper.contains("PRIVATE KEY-----") {
        return Some(KeyGuardBlock {
            kind: "PEM Private Key Block".to_string(),
            message: "Detected a PEM private key header. LichenPQC never accepts private keys; provide public certificates or public keys only.".to_string(),
            platform_boundary_note: BROWSER_HYGIENE_DISCLAIMER.to_string(),
        });
    }

    // PuTTY .ppk private key file
    if upper.contains("PUTTY-USER-KEY-FILE-") && upper.contains("PRIVATE-LINES:") {
        return Some(KeyGuardBlock {
            kind: "PuTTY PPK Private Key".to_string(),
            message: "Detected PuTTY .ppk private key data. Export the public key (ssh-rsa / ecdsa-sha2-*) instead.".to_string(),
            platform_boundary_note: BROWSER_HYGIENE_DISCLAIMER.to_string(),
        });
    }

    // gpg --with-colons secret key export lines (sec: or ssb:)
    for line in input.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("sec:") || trimmed.starts_with("ssb:") {
            return Some(KeyGuardBlock {
                kind: "GPG Secret Key Listing (sec:/ssb:)".to_string(),
                message: "Detected GPG secret-key output (sec:/ssb:). Run `gpg -k --with-colons` (public keyring only) instead of `gpg -K`.".to_string(),
                platform_boundary_note: BROWSER_HYGIENE_DISCLAIMER.to_string(),
            });
        }
    }

    None
}

/// Checks mutable text input and immediately zeroizes the buffer if private key material is detected.
pub fn guard_and_zeroize(input: &mut String) -> Result<(), KeyGuardBlock> {
    if let Some(block) = inspect_for_private_key(input) {
        input.zeroize();
        return Err(block);
    }
    Ok(())
}

/// Inspects raw bytes (e.g. uploaded binary file) and zeroizes buffer if private key markers appear.
pub fn guard_bytes_and_zeroize(bytes: &mut Vec<u8>) -> Result<(), KeyGuardBlock> {
    if let Ok(text) = std::str::from_utf8(bytes) {
        if let Some(block) = inspect_for_private_key(text) {
            bytes.zeroize();
            return Err(block);
        }
    } else {
        // Lossy check for embedded PEM headers in mixed binary files
        let lossy = String::from_utf8_lossy(bytes);
        if let Some(block) = inspect_for_private_key(&lossy) {
            bytes.zeroize();
            return Err(block);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_and_zeroizes_openssh_private_key() {
        let mut s = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAA=\n-----END OPENSSH PRIVATE KEY-----".to_string();
        let err = guard_and_zeroize(&mut s).unwrap_err();
        assert_eq!(err.kind, "OpenSSH Private Key");
        assert!(s.is_empty(), "buffer must be wiped after KeyGuard trigger");
    }

    #[test]
    fn blocks_and_zeroizes_pem_ec_private_key() {
        let mut s = "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE...\n-----END EC PRIVATE KEY-----".to_string();
        let err = guard_and_zeroize(&mut s).unwrap_err();
        assert_eq!(err.kind, "PEM EC Private Key");
        assert!(s.is_empty());
    }

    #[test]
    fn blocks_pgp_private_key_block() {
        let mut s = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\n-----END PGP PRIVATE KEY BLOCK-----".to_string();
        let err = guard_and_zeroize(&mut s).unwrap_err();
        assert_eq!(err.kind, "OpenPGP / GPG Private Key Block");
        assert!(s.is_empty());
    }

    #[test]
    fn blocks_putty_ppk_private_key() {
        let mut s = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nPrivate-Lines: 1\nAAAA".to_string();
        let err = guard_and_zeroize(&mut s).unwrap_err();
        assert_eq!(err.kind, "PuTTY PPK Private Key");
        assert!(s.is_empty());
    }

    #[test]
    fn blocks_gpg_secret_colons_output() {
        let mut s = "sec:u:255:22:ABCDEF1234567890:1700000000:::u:::scESC::::::23::0:\n".to_string();
        let err = guard_and_zeroize(&mut s).unwrap_err();
        assert!(err.kind.contains("GPG Secret Key"));
        assert!(s.is_empty());
    }

    #[test]
    fn allows_public_cert_ssh_and_pgp_keys() {
        let mut cert = "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----".to_string();
        assert!(guard_and_zeroize(&mut cert).is_ok());
        assert!(!cert.is_empty());

        let mut pgp = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nmQINBF...\n-----END PGP PUBLIC KEY BLOCK-----".to_string();
        assert!(guard_and_zeroize(&mut pgp).is_ok());

        let mut ssh = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINzmaKr8fHsDNPeht128GMbA ops@host".to_string();
        assert!(guard_and_zeroize(&mut ssh).is_ok());
    }
}
