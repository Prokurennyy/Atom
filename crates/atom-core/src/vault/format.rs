//! Формат `vault.atv` и модель индекса.
//!
//! Файл = заголовок (62 байта) || XChaCha20-Poly1305(K_idx, nonce, JSON индекса, AAD = заголовок).
//! Заголовок: "ATOMVLT1" · версия u16 LE · vault_id (16) · epoch u32 LE · generation u64 LE · nonce (24).
//! Разбор строгий: неизвестная версия, лишние поля JSON, превышение пределов — ошибка.

use super::crypto::{self, VaultKeys, NONCE_LEN, TAG_LEN};
use super::VaultError;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroizing;

pub const MAGIC: &[u8; 8] = b"ATOMVLT1";
pub const VERSION: u16 = 1;
pub const HEADER_LEN: usize = 8 + 2 + 16 + 4 + 8 + NONCE_LEN;
/// Предел размера файла хранилища.
pub const MAX_FILE: u64 = 64 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 50_000;
pub const MAX_ORIGIN: usize = 2048;
pub const MAX_USERNAME: usize = 512;
pub const MAX_NOTE: usize = 4096;
pub const MAX_PASSWORD: usize = 1024;
pub const MAX_HISTORY: usize = 5;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Header {
    pub vault_id: [u8; 16],
    pub epoch: u32,
    pub generation: u64,
    pub nonce: [u8; NONCE_LEN],
}

impl Header {
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[..8].copy_from_slice(MAGIC);
        b[8..10].copy_from_slice(&VERSION.to_le_bytes());
        b[10..26].copy_from_slice(&self.vault_id);
        b[26..30].copy_from_slice(&self.epoch.to_le_bytes());
        b[30..38].copy_from_slice(&self.generation.to_le_bytes());
        b[38..62].copy_from_slice(&self.nonce);
        b
    }

    /// Только заголовок, без расшифровки: проверка метки, версии и минимальной длины файла.
    pub fn parse(bytes: &[u8]) -> Result<Header, VaultError> {
        if bytes.len() as u64 > MAX_FILE {
            return Err(VaultError::Limit("размер файла хранилища"));
        }
        if bytes.len() < HEADER_LEN + TAG_LEN {
            return Err(VaultError::Format("файл короче заголовка и тега"));
        }
        if &bytes[..8] != MAGIC {
            return Err(VaultError::Format("метка файла"));
        }
        if u16::from_le_bytes([bytes[8], bytes[9]]) != VERSION {
            return Err(VaultError::Format("версия формата"));
        }
        let mut vault_id = [0u8; 16];
        vault_id.copy_from_slice(&bytes[10..26]);
        let epoch = u32::from_le_bytes(bytes[26..30].try_into().unwrap());
        let generation = u64::from_le_bytes(bytes[30..38].try_into().unwrap());
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[38..62]);
        if epoch == 0 {
            return Err(VaultError::Format("эпоха 0"));
        }
        Ok(Header { vault_id, epoch, generation, nonce })
    }
}

/// Собрать файл: заголовок + шифротекст индекса. AAD — заголовок целиком.
pub fn encode_file(header: &Header, keys: &VaultKeys, plaintext: &[u8]) -> Result<Vec<u8>, VaultError> {
    let hb = header.to_bytes();
    let ct = crypto::seal(keys.index_key(), &header.nonce, plaintext, &hb)?;
    let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
    out.extend_from_slice(&hb);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Разобрать и расшифровать файл. Сначала заголовок, потом тег; содержимое — только после
/// успешной проверки тега.
pub fn decode_file(bytes: &[u8], keys: &VaultKeys) -> Result<(Header, Zeroizing<Vec<u8>>), VaultError> {
    let header = Header::parse(bytes)?;
    let pt = crypto::open(keys.index_key(), &header.nonce, &bytes[HEADER_LEN..], &bytes[..HEADER_LEN])?;
    Ok((header, pt))
}

/// Идентификатор записи: 16 случайных байт. Не секрет.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct EntryId(pub [u8; 16]);

impl fmt::Debug for EntryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EntryId({})", crypto::hex(&self.0))
    }
}

/// Запечатанный пароль: nonce, шифротекст с тегом и `rev`, с которым он запечатан.
#[derive(Clone, PartialEq, Eq)]
pub struct Sealed {
    pub nonce: [u8; NONCE_LEN],
    pub ct: Vec<u8>,
    pub rev: u32,
}

impl fmt::Debug for Sealed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sealed(rev {}, {} байт)", self.rev, self.ct.len())
    }
}

/// Запись индекса. Пароль и история — только в запечатанном виде.
#[derive(Clone)]
pub struct Entry {
    pub id: EntryId,
    pub origin: String,
    pub username: String,
    pub note: String,
    pub created: u64,
    pub updated: u64,
    /// Ревизия текущего пароля (Д1): растёт при каждой смене.
    pub secret_rev: u32,
    pub secret: Sealed,
    /// История: [0] — слот 1 (последний прежний пароль), до [`MAX_HISTORY`].
    pub history: Vec<Sealed>,
}

impl fmt::Debug for Entry {
    // Логин и заметка не выводятся: Debug не должен раскрывать данные человека.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Entry({:?}, история {})", self.id, self.history.len())
    }
}

#[derive(Clone, Default)]
pub struct Index {
    pub entries: Vec<Entry>,
}

impl fmt::Debug for Index {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Index({} записей)", self.entries.len())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireIndex {
    v: u32,
    entries: Vec<WireEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEntry {
    id: String,
    origin: String,
    username: String,
    note: String,
    created: u64,
    updated: u64,
    rev: u32,
    secret: WireSealed,
    history: Vec<WireSealed>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireSealed {
    n: String,
    c: String,
    r: u32,
}

fn wire_sealed(s: &Sealed) -> WireSealed {
    WireSealed { n: crypto::hex(&s.nonce), c: crypto::hex(&s.ct), r: s.rev }
}

fn from_wire_sealed(w: &WireSealed) -> Result<Sealed, VaultError> {
    let n = crypto::unhex(&w.n, NONCE_LEN)?;
    let nonce: [u8; NONCE_LEN] = n.try_into().map_err(|_| VaultError::Format("длина nonce"))?;
    let ct = crypto::unhex(&w.c, MAX_PASSWORD + TAG_LEN)?;
    if ct.len() < TAG_LEN {
        return Err(VaultError::Format("шифротекст пароля короче тега"));
    }
    Ok(Sealed { nonce, ct, rev: w.r })
}

/// Сериализуемый вид записи, который только ЗАИМСТВУЕТ сайт, логин и заметку у индекса:
/// промежуточных копий этих строк при сериализации нет (ревью шага 1, п. 3). Порядок и
/// имена полей те же, что у [`WireEntry`], — формат файла не меняется (проверено тестом).
#[derive(Serialize)]
struct WireIndexOut<'a> {
    v: u32,
    entries: Vec<WireEntryOut<'a>>,
}

#[derive(Serialize)]
struct WireEntryOut<'a> {
    /// Идентификатор, nonce и шифротексты в hex — не секреты.
    id: String,
    origin: &'a str,
    username: &'a str,
    note: &'a str,
    created: u64,
    updated: u64,
    rev: u32,
    secret: WireSealed,
    history: Vec<WireSealed>,
}

/// Считает байты, ничего не храня: размер JSON до записи.
struct ByteCount(usize);

impl std::io::Write for ByteCount {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0 += b.len();
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Индекс в JSON. Логины и заметки попадают только в итоговый буфер: он выделен сразу
/// нужного размера (без перевыделений, которые оставили бы старые куски в памяти) и
/// затирается при уничтожении.
pub fn index_to_json(index: &Index) -> Zeroizing<Vec<u8>> {
    let wire = WireIndexOut {
        v: 1,
        entries: index
            .entries
            .iter()
            .map(|e| WireEntryOut {
                id: crypto::hex(&e.id.0),
                origin: &e.origin,
                username: &e.username,
                note: &e.note,
                created: e.created,
                updated: e.updated,
                rev: e.secret_rev,
                secret: wire_sealed(&e.secret),
                history: e.history.iter().map(wire_sealed).collect(),
            })
            .collect(),
    };
    let mut count = ByteCount(0);
    serde_json::to_writer(&mut count, &wire).expect("сериализация индекса");
    let mut out = Zeroizing::new(Vec::with_capacity(count.0));
    serde_json::to_writer(&mut *out, &wire).expect("сериализация индекса");
    debug_assert_eq!(out.len(), out.capacity(), "буфер JSON не перевыделялся");
    out
}

/// Разбор индекса со строгой проверкой пределов и уникальности.
pub fn index_from_json(bytes: &[u8]) -> Result<Index, VaultError> {
    let wire: WireIndex = serde_json::from_slice(bytes).map_err(|_| VaultError::Format("JSON индекса"))?;
    if wire.v != 1 {
        return Err(VaultError::Format("версия индекса"));
    }
    if wire.entries.len() > MAX_ENTRIES {
        return Err(VaultError::Limit("число записей"));
    }
    let mut seen = std::collections::HashSet::with_capacity(wire.entries.len());
    let mut entries = Vec::with_capacity(wire.entries.len());
    // Строки переносятся из разобранного вида в запись без копирования.
    for w in wire.entries {
        let id: [u8; 16] = crypto::unhex(&w.id, 16)?.try_into().map_err(|_| VaultError::Format("длина id"))?;
        if !seen.insert(id) {
            return Err(VaultError::Format("повтор id"));
        }
        if w.origin.is_empty() || w.origin.len() > MAX_ORIGIN {
            return Err(VaultError::Limit("длина сайта"));
        }
        if w.username.len() > MAX_USERNAME {
            return Err(VaultError::Limit("длина логина"));
        }
        if w.note.len() > MAX_NOTE {
            return Err(VaultError::Limit("длина заметки"));
        }
        if w.history.len() > MAX_HISTORY {
            return Err(VaultError::Limit("длина истории"));
        }
        let secret = from_wire_sealed(&w.secret)?;
        if secret.rev != w.rev {
            return Err(VaultError::Format("ревизия текущего пароля"));
        }
        let history = w.history.iter().map(from_wire_sealed).collect::<Result<Vec<_>, _>>()?;
        entries.push(Entry {
            id: EntryId(id),
            origin: w.origin,
            username: w.username,
            note: w.note,
            created: w.created,
            updated: w.updated,
            secret_rev: w.rev,
            secret,
            history,
        });
    }
    Ok(Index { entries })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::RootKey;

    fn keys() -> VaultKeys {
        VaultKeys::derive(&RootKey::from_bytes([3u8; 32]), &[4u8; 16])
    }

    fn header() -> Header {
        Header { vault_id: [4u8; 16], epoch: 1, generation: 7, nonce: [9u8; 24] }
    }

    #[test]
    fn roundtrip_and_every_byte_is_protected() {
        let k = keys();
        let file = encode_file(&header(), &k, br#"{"v":1,"entries":[]}"#).unwrap();
        let (h, pt) = decode_file(&file, &k).unwrap();
        assert_eq!(h, header());
        assert_eq!(&pt[..], br#"{"v":1,"entries":[]}"#);
        // Каждый байт: заголовок (метка, версия, vault_id, epoch, generation, nonce),
        // шифротекст и тег. Ни одно изменение не проходит.
        for i in 0..file.len() {
            let mut bad = file.clone();
            bad[i] ^= 0x01;
            let part = if i < 8 {
                "метка"
            } else if i < 10 {
                "версия"
            } else if i < 38 {
                "vault_id/epoch/generation"
            } else if i < HEADER_LEN {
                "nonce"
            } else if i < file.len() - TAG_LEN {
                "шифротекст"
            } else {
                "тег"
            };
            assert!(decode_file(&bad, &k).is_err(), "байт {i} ({part}) изменён, а файл открылся");
        }
    }

    #[test]
    fn header_is_strict() {
        let k = keys();
        let file = encode_file(&header(), &k, b"{}").unwrap();
        assert_eq!(decode_file(&file[..HEADER_LEN + 3], &k).unwrap_err(), VaultError::Format("файл короче заголовка и тега"));
        let mut v2 = file.clone();
        v2[8] = 2;
        assert_eq!(Header::parse(&v2).unwrap_err(), VaultError::Format("версия формата"));
        let mut m = file.clone();
        m[0] = b'X';
        assert_eq!(Header::parse(&m).unwrap_err(), VaultError::Format("метка файла"));
        assert_eq!(decode_file(&file, &VaultKeys::derive(&RootKey::from_bytes([5u8; 32]), &[4u8; 16])).unwrap_err(), VaultError::Auth);
    }

    #[test]
    fn index_validation() {
        let ok = br#"{"v":1,"entries":[]}"#;
        assert!(index_from_json(ok).is_ok());
        assert!(index_from_json(br#"{"v":1,"entries":[],"x":1}"#).is_err(), "лишнее поле");
        assert!(index_from_json(br#"{"v":2,"entries":[]}"#).is_err(), "версия");
        let ent = |id: &str, user_len: usize, hist: usize| {
            let s = format!(r#"{{"n":"{}","c":"{}","r":0}}"#, "00".repeat(24), "11".repeat(20));
            format!(
                r#"{{"id":"{id}","origin":"https://a.example","username":"{}","note":"","created":0,"updated":0,"rev":0,"secret":{s},"history":[{}]}}"#,
                "u".repeat(user_len),
                vec![s.clone(); hist].join(",")
            )
        };
        let one = format!(r#"{{"v":1,"entries":[{}]}}"#, ent(&"ab".repeat(16), 3, 0));
        assert_eq!(index_from_json(one.as_bytes()).unwrap().entries.len(), 1);
        let dup = format!(r#"{{"v":1,"entries":[{},{}]}}"#, ent(&"ab".repeat(16), 3, 0), ent(&"ab".repeat(16), 3, 0));
        assert!(index_from_json(dup.as_bytes()).is_err(), "повтор id");
        let long = format!(r#"{{"v":1,"entries":[{}]}}"#, ent(&"ab".repeat(16), MAX_USERNAME + 1, 0));
        assert!(index_from_json(long.as_bytes()).is_err(), "длинный логин");
        let hist = format!(r#"{{"v":1,"entries":[{}]}}"#, ent(&"ab".repeat(16), 3, MAX_HISTORY + 1));
        assert!(index_from_json(hist.as_bytes()).is_err(), "длинная история");
        let badhex = format!(r#"{{"v":1,"entries":[{}]}}"#, ent(&"zz".repeat(16), 3, 0));
        assert!(index_from_json(badhex.as_bytes()).is_err(), "не hex");
    }

    #[test]
    fn json_without_intermediate_copies_keeps_format() {
        // Строки с кавычками, обратной косой, управляющими символами и не-ASCII.
        let sealed = |b: u8| Sealed { nonce: [b; NONCE_LEN], ct: vec![b; 40], rev: 1 };
        let mut index = Index::default();
        for (i, (u, n)) in [("al\"ice", "line1\nline2\t\\"), ("пользователь", "заметка \u{1}\u{1f}"), ("", "")].iter().enumerate() {
            index.entries.push(Entry {
                id: EntryId([i as u8; 16]),
                origin: format!("https://{i}.example/\"q\""),
                username: u.to_string(),
                note: n.to_string(),
                created: 1,
                updated: 2,
                secret_rev: 1,
                secret: sealed(i as u8),
                history: vec![sealed(9)],
            });
        }
        let out = index_to_json(&index);
        // Буфер не перевыделялся: ёмкость ровно равна длине.
        assert_eq!(out.len(), out.capacity());
        // Формат не изменился: побайтно то же, что прежняя сериализация через копии строк.
        let old = WireIndex {
            v: 1,
            entries: index
                .entries
                .iter()
                .map(|e| WireEntry {
                    id: crypto::hex(&e.id.0),
                    origin: e.origin.clone(),
                    username: e.username.clone(),
                    note: e.note.clone(),
                    created: e.created,
                    updated: e.updated,
                    rev: e.secret_rev,
                    secret: wire_sealed(&e.secret),
                    history: e.history.iter().map(wire_sealed).collect(),
                })
                .collect(),
        };
        assert_eq!(&out[..], &serde_json::to_vec(&old).unwrap()[..]);
        // И читается обратно без потерь.
        let back = index_from_json(&out).unwrap();
        assert_eq!(back.entries.len(), 3);
        for (a, b) in back.entries.iter().zip(&index.entries) {
            assert_eq!((&a.origin, &a.username, &a.note, a.secret == b.secret), (&b.origin, &b.username, &b.note, true));
        }
    }
}
