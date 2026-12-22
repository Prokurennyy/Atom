//! Криптография хранилища: только готовые примитивы RustCrypto, своей криптографии нет.
//!
//! - XChaCha20-Poly1305 (`chacha20poly1305`), ключ 32 байта, nonce 24 байта, тег 16 байт.
//! - HKDF-SHA256 (`hkdf`): K → K_idx, K_sec (Д1); K_sec → K_entry каждой записи (Д11).
//! - Случайность только из системного генератора; при его ошибке операция отменяется (Д16).

use super::{RootKey, VaultError};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use std::fmt;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// Источник случайных байтов. В Atom — только [`OsRandom`]; другой источник бывает лишь в
/// тестах (повтор nonce, отказ генератора).
pub trait RandomSource {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), VaultError>;
}

/// Системный генератор (на Windows — `ProcessPrng`/`BCryptGenRandom` через `getrandom`).
pub struct OsRandom;

impl RandomSource for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), VaultError> {
        getrandom::getrandom(buf).map_err(|_| VaultError::Rng)
    }
}

/// Ключи одной эпохи: K_idx для индекса и K_sec — основа ключей записей.
pub struct VaultKeys {
    idx: Zeroizing<[u8; KEY_LEN]>,
    sec: Zeroizing<[u8; KEY_LEN]>,
}

impl fmt::Debug for VaultKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultKeys(..)")
    }
}

fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    // 32 байта всегда допустимы для HKDF-SHA256 (предел — 255 × 32).
    hk.expand(info, &mut out[..]).expect("HKDF: 32 байта допустимы");
    out
}

impl VaultKeys {
    /// Д1: PRK = Extract("atom-vault-v1" || vault_id, K); K_idx = Expand(PRK, "atom/index/v1");
    /// K_sec = Expand(PRK, "atom/secret/v1").
    pub fn derive(root: &RootKey, vault_id: &[u8; 16]) -> Self {
        let mut salt = Vec::with_capacity(13 + 16);
        salt.extend_from_slice(b"atom-vault-v1");
        salt.extend_from_slice(vault_id);
        let hk = Hkdf::<Sha256>::new(Some(&salt), root.expose());
        let mut idx = Zeroizing::new([0u8; KEY_LEN]);
        let mut sec = Zeroizing::new([0u8; KEY_LEN]);
        hk.expand(b"atom/index/v1", &mut idx[..]).expect("HKDF: 32 байта допустимы");
        hk.expand(b"atom/secret/v1", &mut sec[..]).expect("HKDF: 32 байта допустимы");
        VaultKeys { idx, sec }
    }

    pub(crate) fn index_key(&self) -> &[u8; KEY_LEN] {
        &self.idx
    }

    /// Д11: K_entry = Expand(Extract("atom-entry-v1" || vault_id, K_sec), "atom/entry/v1" || entry_id).
    /// Ключ живёт одну операцию: вызывающий получает `Zeroizing` и не хранит его.
    pub(crate) fn entry_key(&self, vault_id: &[u8; 16], entry_id: &[u8; 16]) -> Zeroizing<[u8; KEY_LEN]> {
        let mut salt = Vec::with_capacity(13 + 16);
        salt.extend_from_slice(b"atom-entry-v1");
        salt.extend_from_slice(vault_id);
        let mut info = Vec::with_capacity(13 + 16);
        info.extend_from_slice(b"atom/entry/v1");
        info.extend_from_slice(entry_id);
        hkdf32(&salt, &self.sec[..], &info)
    }
}

/// Зашифровать. Возвращает шифротекст с тегом в конце.
pub fn seal(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, VaultError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher.encrypt(XNonce::from_slice(nonce), Payload { msg: plaintext, aad }).map_err(|_| VaultError::Format("шифрование"))
}

/// Расшифровать и проверить тег. Любое расхождение — [`VaultError::Auth`] без подробностей.
pub fn open(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], ciphertext: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if ciphertext.len() < TAG_LEN {
        return Err(VaultError::Format("шифротекст короче тега"));
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher.decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad }).map(Zeroizing::new).map_err(|_| VaultError::Auth)
}

/// Д1: AAD пароля = "atom-secret-v1" || vault_id || entry_id || len(origin) (u32 LE) || origin
/// || slot (u8: 0 — текущий, 1..5 — история) || secret_rev (u32 LE).
pub fn secret_aad(vault_id: &[u8; 16], entry_id: &[u8; 16], origin: &str, slot: u8, rev: u32) -> Vec<u8> {
    let mut a = Vec::with_capacity(14 + 16 + 16 + 4 + origin.len() + 1 + 4);
    a.extend_from_slice(b"atom-secret-v1");
    a.extend_from_slice(vault_id);
    a.extend_from_slice(entry_id);
    a.extend_from_slice(&(origin.len() as u32).to_le_bytes());
    a.extend_from_slice(origin.as_bytes());
    a.push(slot);
    a.extend_from_slice(&rev.to_le_bytes());
    a
}

/// Новый nonce, не совпадающий ни с одним из `used` (Д16). Совпадение — новый запрос к
/// генератору; ошибка генератора — ошибка операции. Более 8 совпадений подряд означают
/// неисправный генератор: операция отменяется, а не продолжается с повтором.
pub fn fresh_nonce(rng: &mut dyn RandomSource, used: &[[u8; NONCE_LEN]]) -> Result<[u8; NONCE_LEN], VaultError> {
    for _ in 0..8 {
        let mut n = [0u8; NONCE_LEN];
        rng.fill(&mut n)?;
        if !used.contains(&n) {
            return Ok(n);
        }
    }
    Err(VaultError::Rng)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(D[(b >> 4) as usize] as char);
        s.push(D[(b & 15) as usize] as char);
    }
    s
}

pub(crate) fn unhex(s: &str, max_len: usize) -> Result<Vec<u8>, VaultError> {
    if !s.len().is_multiple_of(2) || s.len() > max_len * 2 {
        return Err(VaultError::Format("шестнадцатеричная строка"));
    }
    let v = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(VaultError::Format("шестнадцатеричная строка")),
    };
    s.as_bytes().chunks(2).map(|p| Ok(v(p[0])? << 4 | v(p[1])?)).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Тестовый генератор: отдаёт заданные блоки по очереди, потом — счётчик; может отказать.
    pub struct ScriptRng {
        pub script: Vec<Vec<u8>>,
        pub counter: u64,
        pub fail: bool,
        pub calls: usize,
    }

    impl ScriptRng {
        pub fn new() -> Self {
            ScriptRng { script: Vec::new(), counter: 1, fail: false, calls: 0 }
        }
    }

    impl RandomSource for ScriptRng {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), VaultError> {
            self.calls += 1;
            if self.fail {
                return Err(VaultError::Rng);
            }
            if !self.script.is_empty() {
                let b = self.script.remove(0);
                buf.copy_from_slice(&b[..buf.len()]);
                return Ok(());
            }
            for (i, x) in buf.iter_mut().enumerate() {
                *x = (self.counter.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> ((i % 8) * 8)) as u8 ^ i as u8;
            }
            self.counter += 1;
            Ok(())
        }
    }

    fn h(s: &str) -> Vec<u8> {
        unhex(&s.replace(' ', ""), 4096).unwrap()
    }

    /// RFC 5869, тестовый случай 1 (HKDF-SHA256).
    #[test]
    fn hkdf_rfc5869_case1() {
        let ikm = [0x0bu8; 22];
        let salt = h("000102030405060708090a0b0c");
        let info = h("f0f1f2f3f4f5f6f7f8f9");
        let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
        let mut okm = [0u8; 42];
        hk.expand(&info, &mut okm).unwrap();
        assert_eq!(hex(&okm), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
    }

    /// draft-irtf-cfrg-xchacha-03, приложение A.3.1 (AEAD_XChaCha20_Poly1305).
    #[test]
    fn xchacha_draft_vector() {
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let aad = h("50515253c0c1c2c3c4c5c6c7");
        let key: [u8; 32] = h("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").try_into().unwrap();
        let nonce: [u8; 24] = h("404142434445464748494a4b4c4d4e4f5051525354555657").try_into().unwrap();
        let ct = seal(&key, &nonce, pt, &aad).unwrap();
        let expect_ct = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e";
        let expect_tag = "c0875924c1c7987947deafd8780acf49";
        assert_eq!(hex(&ct[..ct.len() - TAG_LEN]), expect_ct);
        assert_eq!(hex(&ct[ct.len() - TAG_LEN..]), expect_tag);
        assert_eq!(&open(&key, &nonce, &ct, &aad).unwrap()[..], &pt[..]);
    }

    #[test]
    fn any_changed_byte_fails() {
        let key = [7u8; 32];
        let nonce = [9u8; 24];
        let ct = seal(&key, &nonce, b"secret-value", b"aad").unwrap();
        for i in 0..ct.len() {
            let mut bad = ct.clone();
            bad[i] ^= 1;
            assert_eq!(open(&key, &nonce, &bad, b"aad"), Err(VaultError::Auth), "байт {i}");
        }
        let mut n2 = nonce;
        n2[0] ^= 1;
        assert_eq!(open(&key, &n2, &ct, b"aad"), Err(VaultError::Auth));
        assert_eq!(open(&key, &nonce, &ct, b"aaD"), Err(VaultError::Auth));
        assert_eq!(open(&[8u8; 32], &nonce, &ct, b"aad"), Err(VaultError::Auth));
    }

    #[test]
    fn keys_are_separated() {
        let root = RootKey::from_bytes([1u8; 32]);
        let a = VaultKeys::derive(&root, &[2u8; 16]);
        let b = VaultKeys::derive(&root, &[3u8; 16]);
        assert_ne!(a.index_key(), b.index_key(), "другой vault_id — другой K_idx");
        assert_ne!(a.index_key()[..], a.sec[..], "K_idx и K_sec различны");
        let e1 = a.entry_key(&[2u8; 16], &[10u8; 16]);
        let e2 = a.entry_key(&[2u8; 16], &[11u8; 16]);
        assert_ne!(*e1, *e2, "разные записи — разные ключи");
        assert_eq!(*e1, *a.entry_key(&[2u8; 16], &[10u8; 16]), "вывод детерминирован");
        assert_ne!(*e1, *a.sec);
    }

    #[test]
    fn rng_failure_has_no_fallback() {
        let mut rng = ScriptRng::new();
        rng.fail = true;
        assert_eq!(fresh_nonce(&mut rng, &[]), Err(VaultError::Rng));
        assert!(RootKey::generate(&mut rng).is_err());
    }

    #[test]
    fn repeated_nonce_is_redrawn() {
        let used = [[5u8; 24]];
        let mut rng = ScriptRng::new();
        rng.script = vec![vec![5u8; 24], vec![5u8; 24], vec![6u8; 24]];
        assert_eq!(fresh_nonce(&mut rng, &used).unwrap(), [6u8; 24]);
        assert_eq!(rng.calls, 3, "два совпадения — третий запрос");
        // Неисправный генератор (всегда одно и то же) — отказ, а не повтор.
        let mut stuck = ScriptRng::new();
        stuck.script = vec![vec![5u8; 24]; 20];
        assert_eq!(fresh_nonce(&mut stuck, &used), Err(VaultError::Rng));
    }

    #[test]
    fn debug_hides_keys() {
        let root = RootKey::from_bytes([0xABu8; 32]);
        let keys = VaultKeys::derive(&root, &[0u8; 16]);
        let d = format!("{root:?} {keys:?}");
        assert!(!d.contains("171") && !d.to_lowercase().contains("ab"), "{d}");
    }
}
