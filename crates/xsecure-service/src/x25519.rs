// SPDX-License-Identifier: GPL-2.0-or-later

//! WireGuard key pairs with Windows' own X25519 (CNG, RFC 7748).

use std::ptr::{null, null_mut};

use windows_sys::Win32::Security::Cryptography::{
    BCRYPT_ALG_HANDLE, BCRYPT_ECC_CURVE_25519, BCRYPT_ECC_CURVE_NAME, BCRYPT_ECCPRIVATE_BLOB, BCRYPT_ECCPUBLIC_BLOB,
    BCRYPT_ECDH_ALGORITHM, BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC, BCRYPT_KEY_HANDLE, BCryptCloseAlgorithmProvider,
    BCryptDestroyKey, BCryptExportKey, BCryptImportKeyPair, BCryptOpenAlgorithmProvider, BCryptSetProperty,
};

const KEY: usize = 32;
/// `BCRYPT_ECCKEY_BLOB` header: magic and field length.
const HEADER: usize = 8;

struct Algorithm(BCRYPT_ALG_HANDLE);

impl Drop for Algorithm {
    fn drop(&mut self) {
        // SAFETY: opened by `Algorithm::curve25519`.
        unsafe { BCryptCloseAlgorithmProvider(self.0, 0) };
    }
}

impl Algorithm {
    fn curve25519() -> Option<Self> {
        let mut handle = null_mut();
        // SAFETY: the algorithm name is a static NUL-terminated string.
        if unsafe { BCryptOpenAlgorithmProvider(&mut handle, BCRYPT_ECDH_ALGORITHM, null(), 0) } < 0 {
            return None;
        }
        let algorithm = Self(handle);
        // SAFETY: the value is a static NUL-terminated UTF-16 string; its size includes the NUL.
        let status = unsafe {
            let mut len = 0;
            while *BCRYPT_ECC_CURVE_25519.add(len) != 0 {
                len += 1;
            }
            BCryptSetProperty(
                algorithm.0,
                BCRYPT_ECC_CURVE_NAME,
                BCRYPT_ECC_CURVE_25519.cast(),
                ((len + 1) * 2) as u32,
                0,
            )
        };
        (status >= 0).then_some(algorithm)
    }
}

struct Key(BCRYPT_KEY_HANDLE);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: created by `BCryptImportKeyPair`.
        unsafe { BCryptDestroyKey(self.0) };
    }
}

/// The bit fiddling of RFC 7748 section 5. CNG refuses a scalar without it.
fn clamp(mut scalar: [u8; KEY]) -> [u8; KEY] {
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    scalar
}

/// The public key of a private key, or None when Windows has no X25519.
pub(crate) fn public_key(private: &[u8; KEY]) -> Option<[u8; KEY]> {
    let algorithm = Algorithm::curve25519()?;
    // Header, X, Y, d. CNG computes X from d; Y is not used by this curve.
    let mut blob = [0u8; HEADER + 3 * KEY];
    blob[..4].copy_from_slice(&BCRYPT_ECDH_PRIVATE_GENERIC_MAGIC.to_le_bytes());
    blob[4..HEADER].copy_from_slice(&(KEY as u32).to_le_bytes());
    blob[HEADER + 2 * KEY..].copy_from_slice(&clamp(*private));

    let mut handle = null_mut();
    // SAFETY: the blob matches the named format and size.
    let status = unsafe {
        BCryptImportKeyPair(
            algorithm.0,
            null_mut(),
            BCRYPT_ECCPRIVATE_BLOB,
            &mut handle,
            blob.as_ptr(),
            blob.len() as u32,
            0,
        )
    };
    if status < 0 {
        return None;
    }
    let key = Key(handle);
    let mut out = [0u8; HEADER + 2 * KEY];
    let mut written = 0;
    // SAFETY: the output buffer and its size match; the key is alive.
    let status = unsafe {
        BCryptExportKey(key.0, null_mut(), BCRYPT_ECCPUBLIC_BLOB, out.as_mut_ptr(), out.len() as u32, &mut written, 0)
    };
    if status < 0 || (written as usize) < HEADER + KEY {
        return None;
    }
    let public: [u8; KEY] = out[HEADER..HEADER + KEY].try_into().ok()?;
    (public != [0; KEY]).then_some(public)
}

/// A new key pair, `(private, public)`.
pub(crate) fn generate() -> Option<([u8; KEY], [u8; KEY])> {
    let mut private = [0u8; KEY];
    getrandom::fill(&mut private).ok()?;
    let private = clamp(private);
    Some((private, public_key(&private)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(hex: &str) -> [u8; KEY] {
        std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
    }

    /// RFC 7748 section 6.1.
    #[test]
    fn rfc_7748_vectors() {
        for (private, public) in [
            (
                "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            ),
            (
                "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            ),
        ] {
            assert_eq!(public_key(&bytes(private)), Some(bytes(public)));
        }
    }

    #[test]
    fn generated_keys_differ_and_derive() {
        let (a, b) = (generate().unwrap(), generate().unwrap());
        assert_ne!(a.0, b.0);
        assert_eq!(public_key(&a.0), Some(a.1));
    }
}
