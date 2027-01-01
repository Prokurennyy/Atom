//! Хранилище на диске: запись поколениями (Д13), обработка ошибок и восстановление (Д18),
//! операции с записями (Д1, Д11, Д16) и протокол ротации ключа (Д3).
//!
//! Все файловые операции идут через [`FsOps`]. Производственная реализация [`StdFs`] —
//! стандартная библиотека Rust; Windows-специфика (`MOVEFILE_WRITE_THROUGH`, файл-блокировка
//! без совместного доступа) — шаг 2. Тестовая реализация с имитацией сбоев — в тестах ниже.
//!
//! Восстановление опирается только на фактическое состояние файлов и успешную расшифровку:
//! атомарность переименования не предполагается.

use super::crypto::{self, fresh_nonce, secret_aad, RandomSource, VaultKeys, NONCE_LEN};
use super::format::{self, Entry, EntryId, Header, Index, Sealed, MAX_FILE, MAX_HISTORY, MAX_NOTE, MAX_ORIGIN, MAX_PASSWORD, MAX_USERNAME};
use super::{FileProblem, Keyring, KeyringStore, RootKey, VaultError};
use sha2::{Digest, Sha256};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

pub const MAIN: &str = "vault.atv";
pub const MAIN_TMP: &str = "vault.atv.tmp";
/// Копия `vault.atv` для `.1`. Пока файл существует, сдвиг истории не закончен (маркер).
pub const SHIFT_TMP: &str = "vault.atv.1.tmp";
pub const GENS: [&str; 3] = ["vault.atv.1", "vault.atv.2", "vault.atv.3"];
pub const GEN_HINT: &str = "vault.gen";

/// Файловые операции хранилища. Каждая возвращает ошибку ОС как есть.
pub trait FsOps {
    /// Прочитать файл целиком; больше `max` байт — ошибка.
    fn read(&mut self, path: &Path, max: u64) -> io::Result<Vec<u8>>;
    /// Создать (или перезаписать) файл, записать, сбросить на диск, закрыть.
    fn write_synced(&mut self, path: &Path, data: &[u8]) -> io::Result<()>;
    /// Скопировать и сбросить копию на диск.
    fn copy_synced(&mut self, from: &Path, to: &Path) -> io::Result<()>;
    /// Переименовать с заменой существующего файла.
    fn rename_replace(&mut self, from: &Path, to: &Path) -> io::Result<()>;
    fn remove(&mut self, path: &Path) -> io::Result<()>;
    /// Занято ли имя (в том числе ссылкой). «Нет» — только если система ответила «не найден»;
    /// ошибка доступа — ошибка, а не отсутствие.
    fn exists(&mut self, path: &Path) -> io::Result<bool>;
    /// Имена всех файлов папки (без подпапок), включая символические ссылки. Ошибка — ошибка: неполный список не
    /// выдаётся за полный.
    fn list(&mut self, dir: &Path) -> io::Result<Vec<String>>;
}

/// Производственные файловые операции на стандартной библиотеке.
///
/// Ограничение шага 1: `std::fs::rename` на Windows не передаёт `MOVEFILE_WRITE_THROUGH`,
/// а блокировки `passwords\.lock` нет. Это добавляет шаг 2 (Windows API там разрешён).
pub struct StdFs;

impl FsOps for StdFs {
    fn read(&mut self, path: &Path, max: u64) -> io::Result<Vec<u8>> {
        let len = std::fs::metadata(path)?.len();
        if len > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "файл больше предела"));
        }
        std::fs::read(path)
    }
    fn write_synced(&mut self, path: &Path, data: &[u8]) -> io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::File::create(path)?;
        f.write_all(data)?;
        f.sync_all()
    }
    fn copy_synced(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::copy(from, to)?;
        std::fs::OpenOptions::new().write(true).open(to)?.sync_all()
    }
    fn rename_replace(&mut self, from: &Path, to: &Path) -> io::Result<()> {
        std::fs::rename(from, to)
    }
    fn remove(&mut self, path: &Path) -> io::Result<()> {
        std::fs::remove_file(path)
    }
    fn exists(&mut self, path: &Path) -> io::Result<bool> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }
    fn list(&mut self, dir: &Path) -> io::Result<Vec<String>> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            // Не `is_file()`: для символической ссылки он `false`, и ссылка пропала бы из списка.
            if !entry.file_type()?.is_dir() {
                // Имя не в UTF-8 — не наше; но и не пропускаем молча.
                out.push(entry.file_name().into_string().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "имя файла не UTF-8"))?);
            }
        }
        Ok(out)
    }
}

/// `vault.atv.corrupt-N` или `vault.atv.K.corrupt-N`: отложенный нечитаемый файл.
pub fn is_quarantined(name: &str) -> bool {
    [MAIN, GENS[0], GENS[1], GENS[2]]
        .iter()
        .any(|base| name.strip_prefix(base).and_then(|r| r.strip_prefix(".corrupt-")).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
}

/// След прежнего хранилища: любая версия `vault.atv`, в том числе временная и отложенная
/// в `*.corrupt-N`, или подсказка `vault.gen`, которая пишется только после `vault.atv`.
fn is_vault_trace(name: &str) -> bool {
    name.starts_with(MAIN) || name == GEN_HINT
}

/// Кратковременные ошибки (файл занят антивирусом или индексатором): повтор (Д18).
fn transient(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(5) | Some(32) | Some(33))
}

fn io_err(step: &'static str, e: &io::Error) -> VaultError {
    VaultError::Io { step, kind: e.kind(), code: e.raw_os_error() }
}

fn retry<F: FsOps, T>(fs: &mut F, delays: &[Duration; 3], step: &'static str, mut op: impl FnMut(&mut F) -> io::Result<T>) -> Result<T, VaultError> {
    let mut attempt = 0;
    loop {
        match op(fs) {
            Ok(v) => return Ok(v),
            Err(e) if transient(&e) && attempt < delays.len() => {
                std::thread::sleep(delays[attempt]);
                attempt += 1;
            }
            Err(e) => return Err(io_err(step, &e)),
        }
    }
}

/// Итог сохранения. Без данных записей.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SaveReport {
    pub generation: u64,
    /// `.1`–`.3` сдвинуты и текущая версия скопирована в `.1`.
    pub backup_copied: bool,
    pub gen_hint_written: bool,
    /// Повреждённые прошлые версии, перенесённые в `*.corrupt-N` перед сдвигом истории.
    pub quarantined: Vec<String>,
    /// Что не удалось, но не помешало сохранению (Д18: история важнее не текущих данных).
    pub notes: Vec<&'static str>,
}

/// Итог открытия: что нашли на диске и что сделали.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct OpenReport {
    pub generation: u64,
    pub epoch: u32,
    /// Был целый `vault.atv.tmp` новее `vault.atv` — сохранение доведено до конца.
    pub promoted_tmp: bool,
    /// `vault.atv` не открылся, данные взяты из этой прошлой версии.
    pub recovered_from: Option<&'static str>,
    /// Нечитаемые файлы, переименованные в `*.corrupt-N`. Ничего не удаляется.
    pub renamed_corrupt: Vec<String>,
    /// `vault.gen` новее открытого файла: возможен откат к старой копии.
    pub rollback_warning: bool,
    /// Файлов хранилища не было вовсе, хотя набор ключей есть: создано пустое (Д18).
    pub initialized_empty: bool,
    /// Незавершённая ротация доведена до конца.
    pub rotation_resumed: bool,
    /// Ротация не завершилась; останется незавершённой до следующей попытки.
    pub rotation_pending: Option<VaultError>,
    /// Что не удалось, но не помешало открытию (например, история не сдвинута).
    pub notes: Vec<&'static str>,
    /// Найден проверенный `vault.atv.tmp` новее `vault.atv`, но история для его доведения не
    /// подготовлена. `.tmp`, `vault.atv` и `.1`–`.3` не тронуты; в памяти — данные `.tmp`.
    /// Доведение повторяется при следующем открытии и перед любой записью; до успеха
    /// `save()` и `rotate()` возвращают `PromotionPending`.
    pub promotion_pending: bool,
    /// Сдвиг истории не завершён (причина в `notes`): `vault.atv.1.tmp` и поколения оставлены
    /// как есть. Следующая запись сначала завершит сдвиг или вернёт `HistoryPending`.
    pub history_pending: bool,
    /// Служебные временные файлы (`*.rot.tmp`, `vault.gen.tmp`), которые не убраны: наличие не
    /// удалось проверить или удаление отказало. Данные из них не читаются; уборка повторяется
    /// при следующем открытии.
    pub cleanup_pending: Vec<&'static str>,
}

/// Есть ли файл. «Не удалось проверить» — отдельный ответ: он не разрешает ни удалять, ни
/// перезаписывать, ни считать файл отсутствующим.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Presence {
    Absent,
    Present,
    Unknown,
}

/// Что известно о подсказке `vault.gen`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GenHint {
    Missing,
    Value(u64),
    /// Прочитан, но это не номер поколения.
    Malformed,
    /// Больше предела чтения.
    TooLarge,
    /// Занят или нет доступа.
    Denied,
    /// Любая другая ошибка чтения, в том числе устройства.
    ReadFailed,
}

impl GenHint {
    /// Почему файл нельзя ни использовать, ни заменить. `None` — можно.
    fn blocked(self) -> Option<&'static str> {
        match self {
            GenHint::Missing | GenHint::Value(_) => None,
            GenHint::Malformed => Some("vault.gen прочитан, но это не номер поколения: откат не проверен, файл не тронут"),
            GenHint::TooLarge => Some("vault.gen больше допустимого: откат не проверен, файл не тронут"),
            GenHint::Denied => Some("vault.gen недоступен: откат не проверен, файл не тронут"),
            GenHint::ReadFailed => Some("vault.gen не прочитался: откат не проверен, файл не тронут"),
        }
    }
}

/// Итог подготовки истории.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shift {
    /// `.2 → .3`, `.1 → .2`, копия `vault.atv` в `.1` — всё сделано.
    Done,
    /// `vault.atv` нет: сдвигать нечего.
    NoMain,
    /// Ничего не сдвинуто и не перезаписано, незавершённого сдвига нет.
    NotShifted,
    /// Сдвиг не закончен или маркер `.1.tmp` неоднозначен. `vault.atv` перезаписывать нельзя:
    /// по нему повтор узнаёт, с какого шага продолжать.
    Partial,
}

type Hash = [u8; 32];

/// Прошлая версия перед сдвигом: отпечаток всех байт и поколение (`None` — повреждена).
struct Slot {
    hash: Hash,
    generation: Option<u64>,
}

/// Что такое `vault.atv.1.tmp` относительно текущего `vault.atv`.
enum Marker {
    None,
    /// Побайтно равен проверенному `vault.atv`.
    Valid,
    /// Обрывок копирования: начало `vault.atv`, дальше пусто или нули. Своих данных нет.
    Torn,
    /// Целый файл этого хранилища, но не копия `vault.atv` (поколение).
    Other(u64),
    /// Повреждён, чужой или подменён.
    Unknown,
}

fn sha(b: &[u8]) -> Hash {
    Sha256::digest(b).into()
}

fn is_torn_copy(marker: &[u8], main: &[u8]) -> bool {
    let data = marker.iter().rposition(|b| *b != 0).map_or(0, |i| i + 1);
    marker.len() <= main.len() && main.starts_with(&marker[..data])
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RotateReport {
    pub from_epoch: u32,
    pub to_epoch: u32,
    /// Сколько прошлых версий (`.1`–`.3`) перезапечатано новым ключом.
    pub generations_resealed: usize,
    /// Эпохи, ключи которых удалены из набора: каждый файл хранилища полностью проверен
    /// новым ключом, и ни один отложенный (`*.corrupt-N`) файл на них не ссылается.
    pub old_keys_removed: Vec<u32>,
    /// Старые эпохи, ключи которых оставлены ради отложенных `*.corrupt-N` файлов.
    pub old_keys_kept: Vec<u32>,
    /// Отложенные `*.corrupt-N` файлы, из-за которых ключи оставлены.
    pub kept_for: Vec<String>,
    pub notes: Vec<&'static str>,
}

/// Запись без пароля — для списка. Логин и заметка — данные человека, в `Debug` их нет.
#[derive(Clone)]
pub struct EntryMeta {
    pub id: EntryId,
    pub origin: String,
    pub username: String,
    pub note: String,
    pub created: u64,
    pub updated: u64,
    pub history_len: usize,
}

impl fmt::Debug for EntryMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EntryMeta({:?})", self.id)
    }
}

enum ReadOutcome {
    Ok(Header, Index),
    Missing,
    KeyMissing(u32),
    Corrupt,
    Io(VaultError),
}

pub struct Vault<F: FsOps, R: KeyringStore> {
    fs: F,
    ring_store: R,
    ring: Keyring,
    dir: PathBuf,
    rng: Box<dyn RandomSource>,
    vault_id: [u8; 16],
    epoch: u32,
    generation: u64,
    keys: VaultKeys,
    index: Index,
    /// nonce индекса в `vault.atv` и `.1`–`.3` (Д16, п. 2).
    known_index_nonces: Vec<[u8; NONCE_LEN]>,
    /// Поколение проверенного `vault.atv.tmp`, доведение которого отложено (см. `OpenReport`).
    pending_promotion: Option<u64>,
    /// Ошибка `KeyringUnsettled`, после которой экземпляр ничего не меняет и не пишет.
    keyring_unsettled: Option<VaultError>,
    /// Паузы между повторами (Д18): 100, 300, 1000 мс. В тестах — нули.
    pub retry_delays: [Duration; 3],
    /// Только в тестах: испортить данные перед записью, чтобы проверить, что проверка
    /// записанного файла стоит на пути и ловит ошибку.
    #[cfg(test)]
    pub(crate) sabotage: Option<(&'static str, Sabotage)>,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sabotage {
    /// Шифротекст пароля первой записи изменён: файл и индекс целы, пароль не открывается.
    Secret,
    /// История первой записи длиннее предела: JSON цел, индекс не проходит проверку.
    HistoryLimit,
}

/// Единая проверка файла хранилища — для открытия, для только что записанного текущего
/// файла и для перезапечатанных прошлых версий: заголовок (строго), свой `vault_id`, ключ
/// эпохи, тег AEAD, JSON, версия индекса, пределы и структура записей (`index_from_json`).
/// `deep` — ещё и каждый пароль (текущий и история) открывается своим `K_entry` с верным
/// AAD; так проверяется всё, что записано, и всё, после чего удаляется старый ключ.
fn check_file(ring: &Keyring, bytes: &[u8], deep: bool) -> Result<(Header, Index), FileProblem> {
    let header = Header::parse(bytes).map_err(|_| FileProblem::Header)?;
    if header.vault_id != ring.vault_id {
        return Err(FileProblem::ForeignVault);
    }
    let root = ring.key(header.epoch).ok_or(FileProblem::UnknownEpoch(header.epoch))?;
    let keys = VaultKeys::derive(root, &ring.vault_id);
    let (_, pt) = format::decode_file(bytes, &keys).map_err(|e| if e == VaultError::Auth { FileProblem::Auth } else { FileProblem::Header })?;
    let index = format::index_from_json(&pt).map_err(|_| FileProblem::Index)?;
    if deep {
        for e in &index.entries {
            let k = keys.entry_key(&ring.vault_id, &e.id.0);
            let slots = std::iter::once((0u8, &e.secret)).chain(e.history.iter().enumerate().map(|(i, s)| (i as u8 + 1, s)));
            for (slot, s) in slots {
                let aad = secret_aad(&ring.vault_id, &e.id.0, &e.origin, slot, s.rev);
                crypto::open(&k, &s.nonce, &s.ct, &aad).map_err(|_| FileProblem::Secrets)?;
            }
        }
    }
    Ok((header, index))
}

/// Проверка только что записанного файла: побайтно равен задуманному и проходит полную
/// проверку `check_file(deep)` с ожидаемыми эпохой и поколением.
fn verify_written(ring: &Keyring, back: &[u8], file: &[u8], epoch: u32, generation: u64) -> Result<(), FileProblem> {
    if back != file {
        return Err(FileProblem::Mismatch);
    }
    let (h, _) = check_file(ring, back, true)?;
    if h.epoch != epoch || h.generation != generation {
        return Err(FileProblem::Mismatch);
    }
    Ok(())
}

impl<F: FsOps, R: KeyringStore> fmt::Debug for Vault<F, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Vault(эпоха {}, поколение {}, записей {})", self.epoch, self.generation, self.index.entries.len())
    }
}

const DEFAULT_DELAYS: [Duration; 3] = [Duration::from_millis(100), Duration::from_millis(300), Duration::from_millis(1000)];

fn check_len(s: &str, max: usize, what: &'static str) -> Result<(), VaultError> {
    if s.len() > max {
        return Err(VaultError::Limit(what));
    }
    Ok(())
}

/// Собрать файл хранилища с новым nonce индекса, не совпадающим с известными (Д16).
fn encode(
    rng: &mut dyn RandomSource,
    known: &mut Vec<[u8; NONCE_LEN]>,
    vault_id: [u8; 16],
    index: &Index,
    epoch: u32,
    keys: &VaultKeys,
    generation: u64,
) -> Result<Vec<u8>, VaultError> {
    let nonce = fresh_nonce(rng, known)?;
    known.push(nonce);
    let header = Header { vault_id, epoch, generation, nonce };
    let json = format::index_to_json(index);
    format::encode_file(&header, keys, &json)
}

/// Перезапечатать все пароли индекса ключами другой эпохи (ротация, Д3).
fn reseal_index(index: &Index, old: &VaultKeys, new: &VaultKeys, vault_id: &[u8; 16], rng: &mut dyn RandomSource) -> Result<Index, VaultError> {
    let mut out = Index { entries: Vec::with_capacity(index.entries.len()) };
    for e in &index.entries {
        let k_old = old.entry_key(vault_id, &e.id.0);
        let k_new = new.entry_key(vault_id, &e.id.0);
        let mut used: Vec<[u8; NONCE_LEN]> = Vec::new();
        let mut reseal = |s: &Sealed, slot: u8| -> Result<Sealed, VaultError> {
            let aad = secret_aad(vault_id, &e.id.0, &e.origin, slot, s.rev);
            let pt = crypto::open(&k_old, &s.nonce, &s.ct, &aad)?;
            let nonce = fresh_nonce(rng, &used)?;
            used.push(nonce);
            Ok(Sealed { nonce, ct: crypto::seal(&k_new, &nonce, &pt, &aad)?, rev: s.rev })
        };
        let secret = reseal(&e.secret, 0)?;
        let history = e.history.iter().enumerate().map(|(i, s)| reseal(s, i as u8 + 1)).collect::<Result<Vec<_>, _>>()?;
        out.entries.push(Entry { secret, history, ..e.clone() });
    }
    Ok(out)
}

impl<F: FsOps, R: KeyringStore> Vault<F, R> {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// Новое хранилище. Ключ сохраняется в набор ключей ДО первого файла (Д3).
    pub fn create(mut fs: F, mut ring_store: R, dir: PathBuf, mut rng: Box<dyn RandomSource>) -> Result<Self, VaultError> {
        if ring_store.load()?.is_some() || retry(&mut fs, &DEFAULT_DELAYS, "проверка наличия файла", |fs| fs.exists(&dir.join(MAIN)))? {
            return Err(VaultError::AlreadyExists);
        }
        // Та же проверка папки, что и перед пустым хранилищем в `recover_and_load`: рядом со
        // следами прежнего хранилища новый ключ не создаётся и ничего не пишется.
        if retry(&mut fs, &DEFAULT_DELAYS, "список файлов папки", |fs| fs.list(&dir))?.iter().any(|n| is_vault_trace(n)) {
            return Err(VaultError::NoReadableVault);
        }
        let mut vault_id = [0u8; 16];
        rng.fill(&mut vault_id)?;
        let root = RootKey::generate(&mut *rng)?;
        let ring = Keyring { vault_id, keys: vec![(1, root)], rotating: 0 };
        ring_store.store(&ring)?;
        let keys = VaultKeys::derive(ring.key(1).expect("ключ эпохи 1"), &vault_id);
        let mut v = Vault {
            fs,
            ring_store,
            ring,
            dir,
            rng,
            vault_id,
            epoch: 1,
            generation: 0,
            keys,
            index: Index::default(),
            known_index_nonces: Vec::new(),
            pending_promotion: None,
            keyring_unsettled: None,
            retry_delays: DEFAULT_DELAYS,
            #[cfg(test)]
            sabotage: None,
        };
        v.save()?;
        Ok(v)
    }

    /// Отказ любой изменяющей операции, если состояние набора ключей не определено.
    fn check_settled(&self) -> Result<(), VaultError> {
        self.keyring_unsettled.clone().map_or(Ok(()), Err)
    }

    /// Единственное место, где открытое хранилище меняет набор ключей. `self.ring` меняется
    /// только после `Ok`; неопределённый исход запоминается до закрытия экземпляра.
    fn store_ring(&mut self, ring: Keyring) -> Result<(), VaultError> {
        self.check_settled()?;
        if let Err(e) = self.ring_store.store(&ring) {
            if matches!(e, VaultError::KeyringUnsettled { .. }) {
                self.keyring_unsettled = Some(e.clone());
            }
            return Err(e);
        }
        self.ring = ring;
        Ok(())
    }

    /// Занято ли имя. Ошибка — «неизвестно»: вызывающий обязан остановиться, а не считать
    /// файл отсутствующим.
    fn exists(&mut self, name: &str) -> Result<bool, VaultError> {
        let path = self.path(name);
        let delays = self.retry_delays;
        retry(&mut self.fs, &delays, "проверка наличия файла", |fs| fs.exists(&path))
    }

    fn presence(&mut self, name: &str) -> Presence {
        match self.exists(name) {
            Ok(false) => Presence::Absent,
            Ok(true) => Presence::Present,
            Err(_) => Presence::Unknown,
        }
    }

    /// «Файла нет» — только если так ответило само чтение.
    fn read_file(&mut self, name: &str) -> ReadOutcome {
        let path = self.path(name);
        let delays = self.retry_delays;
        let bytes = match retry(&mut self.fs, &delays, "чтение файла хранилища", |fs| fs.read(&path, MAX_FILE)) {
            Ok(b) => b,
            Err(VaultError::Io { kind: io::ErrorKind::NotFound, .. }) => return ReadOutcome::Missing,
            Err(VaultError::Io { kind: io::ErrorKind::InvalidData, .. }) => return ReadOutcome::Corrupt,
            Err(e) => return ReadOutcome::Io(e),
        };
        match check_file(&self.ring, &bytes, false) {
            Ok((header, index)) => ReadOutcome::Ok(header, index),
            Err(FileProblem::UnknownEpoch(e)) => ReadOutcome::KeyMissing(e),
            Err(_) => ReadOutcome::Corrupt,
        }
    }

    /// Состояние файла для проверок ротации: `None` — файла нет; иначе итог полной проверки.
    /// Ошибка чтения — ошибка: по ней нельзя судить, нужен ли старый ключ.
    fn inspect(&mut self, name: &'static str) -> Result<Option<Result<Header, FileProblem>>, VaultError> {
        let path = self.path(name);
        let delays = self.retry_delays;
        let bytes = match retry(&mut self.fs, &delays, "ротация: проверка файла", |fs| fs.read(&path, MAX_FILE)) {
            Ok(b) => b,
            Err(VaultError::Io { kind: io::ErrorKind::NotFound, .. }) => return Ok(None),
            Err(VaultError::Io { kind: io::ErrorKind::InvalidData, .. }) => return Ok(Some(Err(FileProblem::Header))),
            Err(e) => return Err(e),
        };
        Ok(Some(check_file(&self.ring, &bytes, true).map(|(h, _)| h)))
    }

    #[cfg(test)]
    fn sabotaged(&self, name: &'static str, mut index: Index) -> Index {
        if let (Some((target, kind)), Some(e)) = (self.sabotage, index.entries.first_mut()) {
            if target == name {
                match kind {
                    Sabotage::Secret => e.secret.ct[0] ^= 1,
                    Sabotage::HistoryLimit => {
                        while e.history.len() <= MAX_HISTORY {
                            e.history.push(e.secret.clone());
                        }
                    }
                }
            }
        }
        index
    }

    fn header_nonce(&mut self, name: &str) -> Option<[u8; NONCE_LEN]> {
        let path = self.path(name);
        let bytes = self.fs.read(&path, MAX_FILE).ok()?;
        Header::parse(&bytes).ok().map(|h| h.nonce)
    }

    fn list_dir(&mut self) -> Result<Vec<String>, VaultError> {
        let dir = self.dir.clone();
        let delays = self.retry_delays;
        retry(&mut self.fs, &delays, "список файлов папки", |fs| fs.list(&dir))
    }

    /// Перенести файл в новое уникальное имя `name.corrupt-N` (N — больше всех занятых) и
    /// проверить итог: новое имя есть, старого нет. Ничего не удаляется и не перезаписывается.
    fn quarantine(&mut self, name: &str) -> Result<String, VaultError> {
        let prefix = format!("{name}.corrupt-");
        let names = self.list_dir()?;
        let max = names.iter().filter_map(|n| n.strip_prefix(&prefix)).filter_map(|n| n.parse::<u64>().ok()).max().unwrap_or(0);
        let target = format!("{prefix}{}", max.checked_add(1).ok_or(VaultError::Limit("номер отложенного файла"))?);
        let from = self.path(name);
        let to = self.path(&target);
        if self.exists(&target)? {
            return Err(VaultError::Format("имя для отложенного файла занято"));
        }
        let delays = self.retry_delays;
        retry(&mut self.fs, &delays, "перенос повреждённого файла", |fs| fs.rename_replace(&from, &to))?;
        if !self.exists(&target)? || self.exists(name)? {
            return Err(VaultError::Format("перенос в .corrupt-N не подтверждён"));
        }
        Ok(target)
    }

    fn rename_corrupt(&mut self, name: &str, report: &mut OpenReport) -> Result<(), VaultError> {
        let t = self.quarantine(name)?;
        report.renamed_corrupt.push(t);
        Ok(())
    }

    /// Шаги 2–4 (Д13): `.2 → .3`, `.1 → .2`, копия `vault.atv → .1`. Сбой здесь не мешает
    /// сохранению текущих данных; он только сокращает историю.
    ///
    /// Перед сдвигом каждая существующая `.1`–`.3` проходит полную проверку `check_file`
    /// (заголовок, тег, индекс). Повреждённая или неоднозначная переносится в `*.corrupt-N`
    /// (с проверкой переноса). Если перенос не удался или файл не прочитался, история НЕ
    /// сдвигается вовсе: ни одно поколение не переименовывается и не перезаписывается.
    ///
    /// Возобновляемый порядок (ревью f0783f5). Пусть M — `vault.atv`, A, B, C — `.1`–`.3`:
    ///   S1: `.1.tmp`=M, A, B, C → S2: A, –, B → S3: –, A, B → готово: M, A, B, без `.1.tmp`.
    /// Шаг определяется только по содержимому файлов, поэтому повтор безопасен:
    ///   * `.1` побайтно равна `vault.atv` — сдвиг уже сделан;
    ///   * `.N` переносится, только если её место нужно, то есть она занята и не равна
    ///     `.N+1` (равна — перенос уже сделан, источник не убран). Из S3 `.2` не трогается.
    ///
    /// Начатый сдвиг — `Partial`: `vault.atv` перезаписывать нельзя, `.1.tmp` остаётся.
    /// Непонятный `.1.tmp` — тоже `Partial`, до любых изменений на диске.
    fn shift_backups(&mut self, notes: &mut Vec<&'static str>, quarantined: &mut Vec<String>) -> Shift {
        let main_p = self.path(MAIN);
        let marker_p = self.path(SHIFT_TMP);
        let delays = self.retry_delays;
        let main = match retry(&mut self.fs, &delays, "сдвиг: чтение vault.atv", |fs| fs.read(&main_p, MAX_FILE)) {
            Err(VaultError::Io { kind: io::ErrorKind::NotFound, .. }) => return Shift::NoMain,
            other => other,
        };
        let Ok(had_marker) = self.exists(SHIFT_TMP) else {
            notes.push("наличие vault.atv.1.tmp не удалось проверить: файлы не тронуты");
            return Shift::Partial;
        };
        // Отказ до первого переноса: при маркере сдвиг мог быть начат раньше.
        let not_started = if had_marker { Shift::Partial } else { Shift::NotShifted };

        // 1. Только чтение: vault.atv, маркер, поколения.
        let Ok(main) = main else {
            notes.push("vault.atv не прочитался: история не сдвинута");
            return not_started;
        };
        let Ok((main_h, _)) = check_file(&self.ring, &main, true) else {
            // Вызывающий держит проверенный vault.atv.tmp; повреждённый оригинал откладывается.
            return match self.quarantine(MAIN) {
                Ok(t) => {
                    quarantined.push(t);
                    Shift::NoMain
                }
                Err(_) => {
                    notes.push("повреждённый vault.atv не удалось отложить");
                    Shift::Partial
                }
            };
        };
        let main_hash = sha(&main);
        let mut marker = match self.classify_marker(&main) {
            Ok(m) => m,
            Err(_) => {
                notes.push("vault.atv.1.tmp не прочитался: файлы не тронуты");
                return Shift::Partial;
            }
        };
        let mut slots: [Option<Slot>; 3] = [None, None, None];
        for (i, g) in GENS.iter().enumerate() {
            slots[i] = match self.read_slot(g) {
                Ok(s) => s,
                Err(_) => {
                    notes.push("прошлая версия не прочиталась: история не сдвинута, файлы не тронуты");
                    return not_started;
                }
            };
        }
        // Целый, но не равный vault.atv маркер понятен в одном случае: vault.atv был повреждён
        // и заменён доведённым .tmp. Тогда место .1 свободно, а поколение — между .2 и vault.atv.
        let fills_gap = match marker {
            Marker::Other(g) => slots[0].is_none() && g < main_h.generation && slots[1].as_ref().is_none_or(|s| s.generation.is_some_and(|n| n < g)),
            _ => false,
        };
        if matches!(marker, Marker::Unknown) || (matches!(marker, Marker::Other(_)) && !fills_gap) {
            notes.push("vault.atv.1.tmp не соответствует vault.atv: состояние неоднозначно, файлы не тронуты");
            return Shift::Partial;
        }

        // 2. Повреждённые поколения — в *.corrupt-N.
        for (i, g) in GENS.iter().enumerate() {
            if slots[i].as_ref().is_some_and(|s| s.generation.is_none()) {
                match self.quarantine(g) {
                    Ok(t) => quarantined.push(t),
                    Err(_) => {
                        notes.push("повреждённую прошлую версию не удалось отложить: история не сдвинута, файлы не тронуты");
                        return not_started;
                    }
                }
                slots[i] = None;
            }
        }
        if fills_gap {
            let Ok(Some(slot)) = self.read_slot(SHIFT_TMP) else { return Shift::Partial };
            if !self.move_file(SHIFT_TMP, GENS[0], &slot.hash) {
                notes.push("прежний vault.atv.1.tmp не перенесён в .1");
                return Shift::Partial;
            }
            slots[0] = Some(slot);
            marker = Marker::None;
        }
        let same = |a: &Option<Slot>, b: &Option<Slot>| matches!((a, b), (Some(a), Some(b)) if a.hash == b.hash);

        // 3. Уже сделано (например, переименование прошло, но вернуло ошибку).
        if slots[0].as_ref().is_some_and(|s| s.hash == main_hash) {
            return self.drop_marker(notes);
        }

        // 4. Маркер: проверенная копия vault.atv.
        if !matches!(marker, Marker::Valid) {
            let copied = retry(&mut self.fs, &delays, "копия в .1.tmp", |fs| fs.copy_synced(&main_p, &marker_p)).is_ok()
                && retry(&mut self.fs, &delays, "проверка .1.tmp", |fs| fs.read(&marker_p, MAX_FILE)).is_ok_and(|b| b == main);
            if !copied {
                notes.push("копия текущей версии не создана: история не сдвинута");
                if had_marker {
                    return Shift::Partial;
                }
                let _ = self.fs.remove(&marker_p);
                return if self.presence(SHIFT_TMP) == Presence::Absent { Shift::NotShifted } else { Shift::Partial };
            }
        }

        // 5. Переносы, которые ещё нужны.
        if let Some(s1) = slots[0].as_ref().filter(|_| !same(&slots[0], &slots[1])) {
            if let Some(s2) = slots[1].as_ref().filter(|_| !same(&slots[1], &slots[2])) {
                if !self.move_file(GENS[1], GENS[2], &s2.hash) {
                    let untouched = self.slot_is(GENS[1], Some(&s2.hash)) && self.slot_is(GENS[2], slots[2].as_ref().map(|s| &s.hash));
                    if untouched && !had_marker {
                        let _ = self.fs.remove(&marker_p);
                        if self.presence(SHIFT_TMP) == Presence::Absent {
                            notes.push("сдвиг .2 → .3 не удался: история не сдвинута");
                            return Shift::NotShifted;
                        }
                    }
                    notes.push("сдвиг .2 → .3 не завершён: vault.atv.1.tmp оставлен для повтора");
                    return Shift::Partial;
                }
            }
            if !self.move_file(GENS[0], GENS[1], &s1.hash) {
                notes.push("сдвиг .1 → .2 не завершён: vault.atv.1.tmp оставлен для повтора");
                return Shift::Partial;
            }
        }
        if !self.move_file(SHIFT_TMP, GENS[0], &main_hash) {
            notes.push("последний шаг сдвига .1.tmp → .1 не завершён: vault.atv.1.tmp оставлен для повтора");
            return Shift::Partial;
        }
        self.drop_marker(notes)
    }

    fn read_slot(&mut self, name: &str) -> Result<Option<Slot>, VaultError> {
        let p = self.path(name);
        let delays = self.retry_delays;
        match retry(&mut self.fs, &delays, "проверка прошлой версии", |fs| fs.read(&p, MAX_FILE)) {
            // Глубокая проверка: каждый текущий пароль и каждый элемент истории открываются.
            Ok(b) => Ok(Some(Slot { hash: sha(&b), generation: check_file(&self.ring, &b, true).ok().map(|(h, _)| h.generation) })),
            Err(VaultError::Io { kind: io::ErrorKind::NotFound, .. }) => Ok(None),
            Err(VaultError::Io { kind: io::ErrorKind::InvalidData, .. }) => Ok(Some(Slot { hash: [0; 32], generation: None })),
            Err(e) => Err(e),
        }
    }

    /// `main` — уже прошедший глубокую проверку `vault.atv`.
    fn classify_marker(&mut self, main: &[u8]) -> Result<Marker, VaultError> {
        let p = self.path(SHIFT_TMP);
        let delays = self.retry_delays;
        let b = match retry(&mut self.fs, &delays, "чтение vault.atv.1.tmp", |fs| fs.read(&p, MAX_FILE)) {
            Ok(b) => b,
            Err(VaultError::Io { kind: io::ErrorKind::NotFound, .. }) => return Ok(Marker::None),
            Err(VaultError::Io { kind: io::ErrorKind::InvalidData, .. }) => return Ok(Marker::Unknown),
            Err(e) => return Err(e),
        };
        Ok(if b == main {
            Marker::Valid
        } else if is_torn_copy(&b, main) {
            Marker::Torn
        } else {
            check_file(&self.ring, &b, true).map_or(Marker::Unknown, |(h, _)| Marker::Other(h.generation))
        })
    }

    /// Содержимое файла — ровно `hash` (`None` — файла нет). Ошибка чтения — «не подтверждено».
    fn slot_is(&mut self, name: &str, hash: Option<&Hash>) -> bool {
        let p = self.path(name);
        match (self.fs.read(&p, MAX_FILE), hash) {
            (Err(e), None) => e.kind() == io::ErrorKind::NotFound,
            (Ok(b), Some(h)) => sha(&b) == *h,
            _ => false,
        }
    }

    /// Перенести файл. Ошибке операции не верим на слово: если на новом месте уже нужное
    /// содержимое, шаг выполнен.
    fn move_file(&mut self, from: &str, to: &str, hash: &Hash) -> bool {
        let (f, t) = (self.path(from), self.path(to));
        let delays = self.retry_delays;
        retry(&mut self.fs, &delays, "сдвиг истории", |fs| fs.rename_replace(&f, &t)).is_ok() || self.slot_is(to, Some(hash))
    }

    /// `.1` уже равна `vault.atv`: оставшаяся копия `.1.tmp` лишняя.
    fn drop_marker(&mut self, notes: &mut Vec<&'static str>) -> Shift {
        let p = self.path(SHIFT_TMP);
        match self.presence(SHIFT_TMP) {
            Presence::Absent => return Shift::Done,
            Presence::Unknown => {
                notes.push("наличие vault.atv.1.tmp не удалось проверить: файл не тронут");
                return Shift::Partial;
            }
            Presence::Present => {}
        }
        let _ = self.fs.remove(&p);
        if self.presence(SHIFT_TMP) == Presence::Absent {
            return Shift::Done;
        }
        notes.push("лишний vault.atv.1.tmp не удалён");
        Shift::Partial
    }

    /// При открытии без доведения `.tmp`: завершить начатый сдвиг. Если переносов ещё не
    /// было, маркер — лишняя копия `vault.atv`: он убирается, история не сдвигается.
    fn settle_shift(&mut self, report: &mut OpenReport) {
        match self.exists(SHIFT_TMP) {
            Ok(false) => return,
            Ok(true) => {}
            Err(_) => {
                report.notes.push("наличие vault.atv.1.tmp не удалось проверить: файлы не тронуты");
                report.history_pending = true;
                return;
            }
        }
        let (main_p, delays) = (self.path(MAIN), self.retry_delays);
        let main = retry(&mut self.fs, &delays, "сдвиг: чтение vault.atv", |fs| fs.read(&main_p, MAX_FILE));
        let main = main.ok().filter(|b| check_file(&self.ring, b, true).is_ok());
        let marker = main.as_ref().map(|m| self.classify_marker(m));
        let slots = [self.read_slot(GENS[0]), self.read_slot(GENS[1]), self.read_slot(GENS[2])];
        if let (Some(Ok(Marker::Valid | Marker::Torn)), [Ok(Some(a)), Ok(Some(b)), Ok(c)]) = (&marker, &slots) {
            let moved = a.hash == b.hash || c.as_ref().is_some_and(|c| c.hash == b.hash);
            if !moved && a.generation.is_some() && b.generation.is_some() {
                report.history_pending = self.drop_marker(&mut report.notes) != Shift::Done;
                return;
            }
        }
        if main.is_none() {
            report.notes.push("vault.atv не прошёл полную проверку: незавершённый сдвиг не тронут");
            report.history_pending = true;
            return;
        }
        let mut moved = Vec::new();
        report.history_pending = self.shift_backups(&mut report.notes, &mut moved) != Shift::Done;
        report.renamed_corrupt.extend(moved);
    }

    /// Довести отложенный проверенный `vault.atv.tmp`: только если история подготовлена
    /// полностью. Иначе — `PromotionPending`, ничего не перезаписано.
    fn try_promote(&mut self) -> Result<(), VaultError> {
        let Some(generation) = self.pending_promotion else { return Ok(()) };
        match self.read_file(MAIN_TMP) {
            ReadOutcome::Ok(h, _) if h.generation == generation => {}
            ReadOutcome::Io(e) => return Err(e),
            // .tmp пропал или изменился извне — молча не продолжаем.
            _ => return Err(VaultError::PromotionPending),
        }
        let (mut notes, mut moved) = (Vec::new(), Vec::new());
        if !matches!(self.shift_backups(&mut notes, &mut moved), Shift::Done | Shift::NoMain) {
            return Err(VaultError::PromotionPending);
        }
        let (tmp, main) = (self.path(MAIN_TMP), self.path(MAIN));
        let delays = self.retry_delays;
        retry(&mut self.fs, &delays, "доведение vault.atv.tmp", |fs| fs.rename_replace(&tmp, &main))?;
        self.pending_promotion = None;
        let _ = self.write_gen_hint(generation);
        Ok(())
    }

    fn write_gen_hint(&mut self, generation: u64) -> Result<(), &'static str> {
        const FAILED: &str = "vault.gen не обновлён (подсказка)";
        let tmp = self.path("vault.gen.tmp");
        let dst = self.path(GEN_HINT);
        let delays = self.retry_delays;
        let text = generation.to_string();
        // Непонятный или нечитаемый vault.gen не заменяется; .tmp — только если о нём всё известно.
        if let Some(why) = self.read_gen_hint().blocked() {
            return Err(why);
        }
        self.exists("vault.gen.tmp").map_err(|_| FAILED)?;
        retry(&mut self.fs, &delays, "запись vault.gen.tmp", |fs| fs.write_synced(&tmp, text.as_bytes())).map_err(|_| FAILED)?;
        retry(&mut self.fs, &delays, "переименование vault.gen", |fs| fs.rename_replace(&tmp, &dst)).map_err(|_| FAILED)
    }

    /// Поколение из `vault.gen`; 0 — файла нет или в нём не число. `None` — не прочитался:
    /// что в нём, неизвестно, и перезаписывать его нельзя.
    fn read_gen_hint(&mut self) -> GenHint {
        let p = self.path(GEN_HINT);
        let delays = self.retry_delays;
        match retry(&mut self.fs, &delays, "чтение vault.gen", |fs| fs.read(&p, 32)) {
            Ok(b) => std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse().ok()).map_or(GenHint::Malformed, GenHint::Value),
            Err(VaultError::Io { kind: io::ErrorKind::NotFound, .. }) => GenHint::Missing,
            Err(VaultError::Io { kind: io::ErrorKind::InvalidData, code: None, .. }) => GenHint::TooLarge,
            Err(VaultError::Io { kind: io::ErrorKind::PermissionDenied, .. } | VaultError::Io { code: Some(5 | 32 | 33), .. }) => GenHint::Denied,
            Err(_) => GenHint::ReadFailed,
        }
    }

    /// Записать новый файл с проверкой: 1) временный файл со сбросом на диск; 2) чтение
    /// обратно и расшифровка; 3) сдвиг истории; 4) замена `vault.atv`; 5) `vault.gen`.
    fn commit_main(&mut self, file: &[u8], epoch: u32, generation: u64) -> Result<SaveReport, VaultError> {
        let mut report = SaveReport { generation, ..Default::default() };
        let tmp = self.path(MAIN_TMP);
        let main = self.path(MAIN);
        let delays = self.retry_delays;
        if let Err(e) = retry(&mut self.fs, &delays, "запись vault.atv.tmp", |fs| fs.write_synced(&tmp, file)) {
            let _ = self.fs.remove(&tmp);
            return Err(e);
        }
        let verified = match retry(&mut self.fs, &delays, "чтение vault.atv.tmp", |fs| fs.read(&tmp, MAX_FILE)) {
            Ok(back) => verify_written(&self.ring, &back, file, epoch, generation),
            Err(_) => Err(FileProblem::Mismatch),
        };
        if let Err(p) = verified {
            let _ = self.fs.remove(&tmp);
            return Err(VaultError::Verify(p));
        }
        let shift = self.shift_backups(&mut report.notes, &mut report.quarantined);
        if shift == Shift::Partial {
            // vault.atv — источник и мерило незавершённого сдвига: не перезаписывать.
            // Проверенный vault.atv.tmp остаётся: его доведёт повтор save() или открытие.
            return Err(VaultError::HistoryPending(report.notes.last().copied().unwrap_or("сдвиг не завершён")));
        }
        report.backup_copied = shift == Shift::Done;
        // При ошибке здесь проверенный vault.atv.tmp остаётся: при запуске он будет доведён (Д18).
        retry(&mut self.fs, &delays, "замена vault.atv", |fs| fs.rename_replace(&tmp, &main))?;
        match self.write_gen_hint(generation) {
            Ok(()) => report.gen_hint_written = true,
            Err(why) => report.notes.push(why),
        }
        Ok(report)
    }

    /// Сохранить текущее состояние как новое поколение.
    pub fn save(&mut self) -> Result<SaveReport, VaultError> {
        self.check_settled()?;
        // Запись поверх отложенного .tmp потеряла бы его — сначала довести (ревью 069e439).
        self.try_promote()?;
        let generation = self.generation.checked_add(1).ok_or(VaultError::Limit("поколение"))?;
        #[cfg(test)]
        let sab = self.sabotaged(MAIN, self.index.clone());
        #[cfg(test)]
        let index = &sab;
        #[cfg(not(test))]
        let index = &self.index;
        let file = encode(&mut *self.rng, &mut self.known_index_nonces, self.vault_id, index, self.epoch, &self.keys, generation)?;
        let report = self.commit_main(&file, self.epoch, generation)?;
        self.generation = generation;
        Ok(report)
    }

    /// Открыть хранилище: проверка и восстановление по фактическому состоянию файлов (Д18).
    pub fn open(fs: F, mut ring_store: R, dir: PathBuf, rng: Box<dyn RandomSource>) -> Result<(Self, OpenReport), VaultError> {
        let ring = ring_store.load()?.ok_or(VaultError::Keyring("набора ключей нет"))?;
        let vault_id = ring.vault_id;
        let placeholder = VaultKeys::derive(ring.keys.first().map(|(_, k)| k).ok_or(VaultError::Keyring("набор ключей пуст"))?, &vault_id);
        let mut v = Vault {
            fs,
            ring_store,
            ring,
            dir,
            rng,
            vault_id,
            epoch: 0,
            generation: 0,
            keys: placeholder,
            index: Index::default(),
            known_index_nonces: Vec::new(),
            pending_promotion: None,
            keyring_unsettled: None,
            retry_delays: DEFAULT_DELAYS,
            #[cfg(test)]
            sabotage: None,
        };
        let report = v.recover_and_load()?;
        Ok((v, report))
    }

    /// Для тестов: открыть с нулевыми паузами повторов.
    #[cfg(test)]
    fn open_fast(fs: F, mut rs: R, dir: PathBuf, rng: Box<dyn RandomSource>) -> Result<(Self, OpenReport), VaultError> {
        let r = rs.load()?.ok_or(VaultError::Keyring("набора ключей нет"))?;
        let vault_id = r.vault_id;
        let placeholder = VaultKeys::derive(&r.keys[0].1, &vault_id);
        let mut v = Vault {
            fs,
            ring_store: rs,
            ring: r,
            dir,
            rng,
            vault_id,
            epoch: 0,
            generation: 0,
            keys: placeholder,
            index: Index::default(),
            known_index_nonces: Vec::new(),
            pending_promotion: None,
            keyring_unsettled: None,
            retry_delays: [Duration::ZERO; 3],
            sabotage: None,
        };
        let report = v.recover_and_load()?;
        Ok((v, report))
    }

    fn recover_and_load(&mut self) -> Result<OpenReport, VaultError> {
        let mut report = OpenReport::default();
        let delays = self.retry_delays;
        let main_p = self.path(MAIN);
        let tmp_p = self.path(MAIN_TMP);

        // 1. Основной файл и незавершённое сохранение.
        let mut main = self.read_file(MAIN);
        if let ReadOutcome::Io(e) = &main {
            return Err(e.clone());
        }
        if let ReadOutcome::KeyMissing(e) = &main {
            let e = *e;
            // Д9: это не повреждение. Ничего не переименовывается и не создаётся.
            return Err(VaultError::KeyMissing(e));
        }
        match self.read_file(MAIN_TMP) {
            ReadOutcome::Ok(th, tidx) => {
                let newer = match &main {
                    ReadOutcome::Ok(mh, _) => th.generation > mh.generation,
                    _ => true,
                };
                if newer {
                    // Повреждённый vault.atv не перезаписывается: сначала отложить; не вышло — ошибка.
                    if matches!(main, ReadOutcome::Corrupt) {
                        self.rename_corrupt(MAIN, &mut report)?;
                    }
                    let mut moved = Vec::new();
                    let shift = self.shift_backups(&mut report.notes, &mut moved);
                    report.renamed_corrupt.extend(moved);
                    if matches!(shift, Shift::Done | Shift::NoMain) {
                        retry(&mut self.fs, &delays, "доведение vault.atv.tmp", |fs| fs.rename_replace(&tmp_p, &main_p))?;
                        report.promoted_tmp = true;
                    } else {
                        // История не подготовлена: .tmp не доводится и не удаляется, vault.atv
                        // не перезаписывается. В памяти — данные .tmp (новейшие проверенные).
                        report.promotion_pending = true;
                        self.pending_promotion = Some(th.generation);
                    }
                    main = ReadOutcome::Ok(th, tidx);
                } else {
                    let _ = self.fs.remove(&tmp_p);
                }
            }
            ReadOutcome::Missing => {}
            ReadOutcome::Corrupt => {
                let _ = self.fs.remove(&tmp_p);
            }
            // Содержимое неизвестно: там могут быть новейшие данные. Остановиться до любых
            // изменений на диске; после устранения причины открытие доведёт .tmp.
            ReadOutcome::Io(e) => return Err(e),
            ReadOutcome::KeyMissing(e) => return Err(VaultError::KeyMissing(e)),
        }
        // vault.atv.1.tmp здесь НЕ удаляется: это маркер незавершённого сдвига (см. ниже).
        for t in ["vault.atv.1.rot.tmp", "vault.atv.2.rot.tmp", "vault.atv.3.rot.tmp", "vault.gen.tmp"] {
            let p = self.path(t);
            match self.presence(t) {
                Presence::Absent => {}
                Presence::Present => {
                    if self.fs.remove(&p).is_err() {
                        report.notes.push("временный файл не удалён: остался до следующего открытия");
                        report.cleanup_pending.push(t);
                    }
                }
                Presence::Unknown => {
                    report.notes.push("наличие временного файла не удалось проверить: файл не тронут");
                    report.cleanup_pending.push(t);
                }
            }
        }

        // 2. Основной файл не открылся — прошлые версии по порядку.
        let (header, index) = match main {
            ReadOutcome::Ok(h, i) => (h, i),
            other => {
                let main_missing = matches!(other, ReadOutcome::Missing);
                if matches!(other, ReadOutcome::Corrupt) {
                    self.rename_corrupt(MAIN, &mut report)?;
                }
                let mut found = None;
                let mut any_gen_present = false;
                for g in GENS {
                    match self.read_file(g) {
                        ReadOutcome::Ok(h, i) => {
                            found = Some((g, h, i));
                            break;
                        }
                        ReadOutcome::Missing => {}
                        ReadOutcome::Corrupt => {
                            any_gen_present = true;
                            // Не вышло — файл остаётся как есть; дальше он только читается.
                            if self.rename_corrupt(g, &mut report).is_err() {
                                report.notes.push("повреждённую прошлую версию не удалось отложить");
                            }
                        }
                        ReadOutcome::KeyMissing(e) => return Err(VaultError::KeyMissing(e)),
                        ReadOutcome::Io(e) => return Err(e),
                    }
                }
                // Маркер сдвига — копия последнего vault.atv: если он целый и новее найденного,
                // восстанавливать надо из него. Сам файл остаётся на месте.
                match self.read_file(SHIFT_TMP) {
                    ReadOutcome::Ok(h, i) if found.as_ref().is_none_or(|(_, f, _)| h.generation > f.generation) => found = Some((SHIFT_TMP, h, i)),
                    ReadOutcome::Io(e) => return Err(e),
                    ReadOutcome::Missing => {}
                    _ => any_gen_present = true,
                }
                match found {
                    Some((g, h, i)) => {
                        let gp = self.path(g);
                        retry(&mut self.fs, &delays, "восстановление: копия", |fs| fs.copy_synced(&gp, &tmp_p))?;
                        retry(&mut self.fs, &delays, "восстановление: замена", |fs| fs.rename_replace(&tmp_p, &main_p))?;
                        report.recovered_from = Some(g);
                        (h, i)
                    }
                    None if main_missing && !any_gen_present && report.renamed_corrupt.is_empty() && self.ring.keys.len() == 1 && self.ring.rotating == 0 => {
                        // Набор ключей есть, файлов нет совсем (сбой при создании). Прежде чем
                        // создать пустое, проверить саму папку: отчёт знает только об этом открытии,
                        // а повреждённые версии могли быть отложены раньше.
                        if self.list_dir()?.iter().any(|n| is_vault_trace(n)) {
                            return Err(VaultError::NoReadableVault);
                        }
                        let epoch = self.ring.keys[0].0;
                        self.epoch = epoch;
                        self.keys = VaultKeys::derive(&self.ring.keys[0].1, &self.vault_id);
                        self.generation = 0;
                        self.save()?;
                        report.initialized_empty = true;
                        report.generation = self.generation;
                        report.epoch = self.epoch;
                        return Ok(report);
                    }
                    None => return Err(VaultError::NoReadableVault),
                }
            }
        };
        self.epoch = header.epoch;
        self.generation = header.generation;
        self.keys = VaultKeys::derive(self.ring.key(header.epoch).ok_or(VaultError::KeyMissing(header.epoch))?, &self.vault_id);
        self.index = index;
        if self.pending_promotion.is_none() {
            self.settle_shift(&mut report);
        }

        // 3. Подсказка vault.gen (Д13).
        let hint = self.read_gen_hint();
        report.notes.extend(hint.blocked());
        if report.recovered_from.is_none() && matches!(hint, GenHint::Value(n) if n > self.generation) {
            report.rollback_warning = true;
        }
        // Пока .tmp не доведён, на диске текущий — старый vault.atv: подсказку не поднимать.
        let behind = match hint {
            GenHint::Missing => self.generation > 0,
            GenHint::Value(n) => n < self.generation,
            _ => false,
        };
        if behind && self.pending_promotion.is_none() {
            report.notes.extend(self.write_gen_hint(self.generation).err());
        }

        // 4. Известные nonce индекса (Д16, п. 2).
        self.known_index_nonces.clear();
        for name in [MAIN, MAIN_TMP, SHIFT_TMP, GENS[0], GENS[1], GENS[2]] {
            if let Some(n) = self.header_nonce(name) {
                self.known_index_nonces.push(n);
            }
        }

        // 5. Незавершённая ротация (Д3).
        if self.ring.rotating != 0 {
            match self.finish_rotation() {
                Ok(_) => report.rotation_resumed = true,
                // Какой набор ключей действует, неизвестно: такое хранилище открытым не считается.
                Err(e @ VaultError::KeyringUnsettled { .. }) => return Err(e),
                Err(e) => report.rotation_pending = Some(e),
            }
        }
        report.generation = self.generation;
        report.epoch = self.epoch;
        Ok(report)
    }

    // ---------- Записи ----------

    pub fn len(&self) -> usize {
        self.index.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.entries.is_empty()
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Список записей без паролей.
    pub fn entries(&self) -> Vec<EntryMeta> {
        self.index
            .entries
            .iter()
            .map(|e| EntryMeta {
                id: e.id,
                origin: e.origin.clone(),
                username: e.username.clone(),
                note: e.note.clone(),
                created: e.created,
                updated: e.updated,
                history_len: e.history.len(),
            })
            .collect()
    }

    fn find(&self, id: EntryId) -> Result<usize, VaultError> {
        self.index.entries.iter().position(|e| e.id == id).ok_or(VaultError::NotFound)
    }

    /// Новая запись в памяти. На диск — через [`Vault::save`].
    pub fn add_entry(&mut self, origin: &str, username: &str, note: &str, password: &[u8], now: u64) -> Result<EntryId, VaultError> {
        self.check_settled()?;
        if origin.is_empty() {
            return Err(VaultError::Format("пустой сайт"));
        }
        check_len(origin, MAX_ORIGIN, "длина сайта")?;
        check_len(username, MAX_USERNAME, "длина логина")?;
        check_len(note, MAX_NOTE, "длина заметки")?;
        if password.len() > MAX_PASSWORD {
            return Err(VaultError::Limit("длина пароля"));
        }
        if self.index.entries.len() >= format::MAX_ENTRIES {
            return Err(VaultError::Limit("число записей"));
        }
        let id = loop {
            let mut b = [0u8; 16];
            self.rng.fill(&mut b)?;
            if !self.index.entries.iter().any(|e| e.id.0 == b) {
                break EntryId(b);
            }
        };
        let k = self.keys.entry_key(&self.vault_id, &id.0);
        let nonce = fresh_nonce(&mut *self.rng, &[])?;
        let ct = crypto::seal(&k, &nonce, password, &secret_aad(&self.vault_id, &id.0, origin, 0, 0))?;
        self.index.entries.push(Entry {
            id,
            origin: origin.to_string(),
            username: username.to_string(),
            note: note.to_string(),
            created: now,
            updated: now,
            secret_rev: 0,
            secret: Sealed { nonce, ct, rev: 0 },
            history: Vec::new(),
        });
        Ok(id)
    }

    /// Текущий пароль записи. Ключ записи живёт только внутри этого вызова.
    pub fn reveal(&self, id: EntryId) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let e = &self.index.entries[self.find(id)?];
        let k = self.keys.entry_key(&self.vault_id, &e.id.0);
        crypto::open(&k, &e.secret.nonce, &e.secret.ct, &secret_aad(&self.vault_id, &e.id.0, &e.origin, 0, e.secret_rev))
    }

    /// Пароль из истории: слот 1 — последний прежний.
    pub fn reveal_history(&self, id: EntryId, slot: usize) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let e = &self.index.entries[self.find(id)?];
        let s = e.history.get(slot.wrapping_sub(1)).ok_or(VaultError::NotFound)?;
        let k = self.keys.entry_key(&self.vault_id, &e.id.0);
        crypto::open(&k, &s.nonce, &s.ct, &secret_aad(&self.vault_id, &e.id.0, &e.origin, slot as u8, s.rev))
    }

    /// Сменить пароль: прежний уходит в историю (слот 1), история сдвигается, лишнее отбрасывается.
    pub fn set_password(&mut self, id: EntryId, password: &[u8], now: u64) -> Result<(), VaultError> {
        self.check_settled()?;
        if password.len() > MAX_PASSWORD {
            return Err(VaultError::Limit("длина пароля"));
        }
        let i = self.find(id)?;
        let vault_id = self.vault_id;
        let e = &self.index.entries[i];
        let k = self.keys.entry_key(&vault_id, &e.id.0);
        let new_rev = e.secret_rev.checked_add(1).ok_or(VaultError::Limit("ревизия пароля"))?;
        // Расшифровать всё, что остаётся (это же проверка целостности перед изменением).
        let mut plain: Vec<(Zeroizing<Vec<u8>>, u32)> = Vec::with_capacity(MAX_HISTORY);
        plain.push((crypto::open(&k, &e.secret.nonce, &e.secret.ct, &secret_aad(&vault_id, &e.id.0, &e.origin, 0, e.secret_rev))?, e.secret_rev));
        for (j, s) in e.history.iter().enumerate() {
            plain.push((crypto::open(&k, &s.nonce, &s.ct, &secret_aad(&vault_id, &e.id.0, &e.origin, j as u8 + 1, s.rev))?, s.rev));
        }
        plain.truncate(MAX_HISTORY);
        // Новые nonce не совпадают ни с одним nonce этой записи (Д16, п. 1).
        let mut used: Vec<[u8; NONCE_LEN]> = std::iter::once(e.secret.nonce).chain(e.history.iter().map(|s| s.nonce)).collect();
        let origin = e.origin.clone();
        let mut seal = |pt: &[u8], slot: u8, rev: u32| -> Result<Sealed, VaultError> {
            let nonce = fresh_nonce(&mut *self.rng, &used)?;
            used.push(nonce);
            Ok(Sealed { nonce, ct: crypto::seal(&k, &nonce, pt, &secret_aad(&vault_id, &id.0, &origin, slot, rev))?, rev })
        };
        let secret = seal(password, 0, new_rev)?;
        let history = plain.iter().enumerate().map(|(j, (pt, rev))| seal(pt, j as u8 + 1, *rev)).collect::<Result<Vec<_>, _>>()?;
        let e = &mut self.index.entries[i];
        e.secret = secret;
        e.history = history;
        e.secret_rev = new_rev;
        e.updated = now;
        Ok(())
    }

    /// Изменить сайт, логин, заметку. Смена сайта перезапечатывает пароли: сайт входит в AAD (Д11).
    pub fn update_entry(&mut self, id: EntryId, origin: &str, username: &str, note: &str, now: u64) -> Result<(), VaultError> {
        self.check_settled()?;
        if origin.is_empty() {
            return Err(VaultError::Format("пустой сайт"));
        }
        check_len(origin, MAX_ORIGIN, "длина сайта")?;
        check_len(username, MAX_USERNAME, "длина логина")?;
        check_len(note, MAX_NOTE, "длина заметки")?;
        let i = self.find(id)?;
        let vault_id = self.vault_id;
        if self.index.entries[i].origin != origin {
            let e = &self.index.entries[i];
            let k = self.keys.entry_key(&vault_id, &e.id.0);
            let mut used: Vec<[u8; NONCE_LEN]> = std::iter::once(e.secret.nonce).chain(e.history.iter().map(|s| s.nonce)).collect();
            let mut reseal = |s: &Sealed, slot: u8| -> Result<Sealed, VaultError> {
                let pt = crypto::open(&k, &s.nonce, &s.ct, &secret_aad(&vault_id, &id.0, &e.origin, slot, s.rev))?;
                let nonce = fresh_nonce(&mut *self.rng, &used)?;
                used.push(nonce);
                Ok(Sealed { nonce, ct: crypto::seal(&k, &nonce, &pt, &secret_aad(&vault_id, &id.0, origin, slot, s.rev))?, rev: s.rev })
            };
            let secret = reseal(&e.secret, 0)?;
            let history = e.history.iter().enumerate().map(|(j, s)| reseal(s, j as u8 + 1)).collect::<Result<Vec<_>, _>>()?;
            let e = &mut self.index.entries[i];
            e.secret = secret;
            e.history = history;
        }
        let e = &mut self.index.entries[i];
        e.origin = origin.to_string();
        e.username = username.to_string();
        e.note = note.to_string();
        e.updated = now;
        Ok(())
    }

    /// Убрать запись из индекса. Копии в `.1`–`.3` и резервных копиях остаются (Д5);
    /// их очистка — отдельная операция более поздних шагов.
    pub fn remove_entry(&mut self, id: EntryId) -> Result<(), VaultError> {
        self.check_settled()?;
        let i = self.find(id)?;
        self.index.entries.remove(i);
        Ok(())
    }

    // ---------- Ротация (Д3) ----------

    /// Сменить ключ хранилища. Шаг 1 протокола — сохранить новый ключ в наборе ключей до
    /// того, как им зашифрован хоть один файл.
    pub fn rotate(&mut self) -> Result<RotateReport, VaultError> {
        self.check_settled()?;
        self.try_promote()?;
        if self.ring.rotating != 0 {
            return self.finish_rotation();
        }
        // Проверка до шага 1: при неоднозначном файле ротация не начинается вовсе —
        // новый ключ не создаётся, на диске ничего не меняется.
        self.preflight()?;
        let new_epoch = self.ring.max_epoch().checked_add(1).ok_or(VaultError::Limit("эпоха"))?;
        let root = RootKey::generate(&mut *self.rng)?;
        let mut ring = self.ring.clone();
        ring.keys.push((new_epoch, root));
        ring.rotating = new_epoch;
        self.store_ring(ring)?;
        self.finish_rotation()
    }

    /// Перед первой записью ротации каждый существующий файл хранилища (`vault.atv`,
    /// `.1`–`.3`) должен пройти полную проверку. Иначе — `RotationBlocked`: запись нового
    /// текущего файла сдвинула бы историю (`.2 → .3`, `.1 → .2`, Д13), переименовав или
    /// перезаписав неоднозначный файл. Здесь ничего не пишется.
    fn preflight(&mut self) -> Result<(), VaultError> {
        for name in [MAIN, GENS[0], GENS[1], GENS[2]] {
            if let Some(Err(problem)) = self.inspect(name)? {
                return Err(VaultError::RotationBlocked { file: name, problem });
            }
        }
        Ok(())
    }

    /// Шаги 2–5 протокола. Безопасно вызывать повторно: каждый шаг проверяет, сделан ли он.
    fn finish_rotation(&mut self) -> Result<RotateReport, VaultError> {
        self.try_promote()?;
        let target = self.ring.rotating;
        let mut report = RotateReport { from_epoch: self.epoch, to_epoch: target, ..Default::default() };
        let new_root = self.ring.key(target).ok_or(VaultError::KeyMissing(target))?.clone();
        let delays = self.retry_delays;

        // Шаги 2–3: текущее хранилище на новый ключ (обычная запись с полной проверкой, Д13).
        if self.epoch != target {
            self.preflight()?;
            let new_keys = VaultKeys::derive(&new_root, &self.vault_id);
            let resealed = reseal_index(&self.index, &self.keys, &new_keys, &self.vault_id, &mut *self.rng)?;
            let generation = self.generation.checked_add(1).ok_or(VaultError::Limit("поколение"))?;
            #[cfg(test)]
            let to_write = self.sabotaged(MAIN, resealed.clone());
            #[cfg(not(test))]
            let to_write = &resealed;
            #[cfg(test)]
            let to_write = &to_write;
            let file = encode(&mut *self.rng, &mut self.known_index_nonces, self.vault_id, to_write, target, &new_keys, generation)?;
            self.commit_main(&file, target, generation)?;
            self.index = resealed;
            self.keys = new_keys;
            self.epoch = target;
            self.generation = generation;
        }

        // Шаг 4: прошлые версии — каждая отдельно, с той же полной проверкой записанного.
        // Повреждённые и неоднозначные здесь не трогаются (не удаляются, не перезаписываются);
        // их судьбу решает шаг 5.
        for g in GENS {
            match self.read_file(g) {
                ReadOutcome::Ok(h, idx) if h.epoch != target => {
                    let old_root = self.ring.key(h.epoch).ok_or(VaultError::KeyMissing(h.epoch))?.clone();
                    let old_keys = VaultKeys::derive(&old_root, &self.vault_id);
                    let new_keys = VaultKeys::derive(&new_root, &self.vault_id);
                    let resealed = reseal_index(&idx, &old_keys, &new_keys, &self.vault_id, &mut *self.rng)?;
                    #[cfg(test)]
                    let resealed = self.sabotaged(g, resealed);
                    let file = encode(&mut *self.rng, &mut self.known_index_nonces, self.vault_id, &resealed, target, &new_keys, h.generation)?;
                    let tmp_name = format!("{g}.rot.tmp");
                    let tmp = self.path(&tmp_name);
                    // Остаток прошлой попытки перезаписать можно; неизвестное — нет.
                    self.exists(&tmp_name)?;
                    let dst = self.path(g);
                    retry(&mut self.fs, &delays, "ротация: запись прошлой версии", |fs| fs.write_synced(&tmp, &file))?;
                    let back = retry(&mut self.fs, &delays, "ротация: чтение прошлой версии", |fs| fs.read(&tmp, MAX_FILE))?;
                    if let Err(p) = verify_written(&self.ring, &back, &file, target, h.generation) {
                        let _ = self.fs.remove(&tmp);
                        return Err(VaultError::Verify(p));
                    }
                    retry(&mut self.fs, &delays, "ротация: замена прошлой версии", |fs| fs.rename_replace(&tmp, &dst))?;
                    report.generations_resealed += 1;
                }
                ReadOutcome::Ok(..) | ReadOutcome::Missing => {}
                ReadOutcome::Corrupt | ReadOutcome::KeyMissing(_) => report.notes.push("неоднозначная прошлая версия не тронута"),
                ReadOutcome::Io(e) => return Err(e),
            }
        }

        // Шаг 5 (ревью шага 1, п. 1). Старый ключ удаляется только если про КАЖДЫЙ файл
        // хранилища достоверно известно, что он ему не нужен: файл полностью проверен
        // (`check_file(deep)`) и уже на новой эпохе. Любой другой исход — нечитаемый
        // заголовок, обрезка, неверный тег, неизвестная эпоха, чужой id, ошибка чтения,
        // старая эпоха — останавливает ротацию ДО изменения набора ключей. Признак ротации
        // остаётся, файлы не трогаются; следующее открытие сообщит `rotation_pending`.
        for name in [MAIN, GENS[0], GENS[1], GENS[2]] {
            match self.inspect(name)? {
                None => {}
                Some(Ok(h)) if h.epoch == target => {}
                Some(Ok(h)) => return Err(VaultError::RotationBlocked { file: name, problem: FileProblem::StaleEpoch(h.epoch) }),
                Some(Err(problem)) => return Err(VaultError::RotationBlocked { file: name, problem }),
            }
        }
        // Отложенные `*.corrupt-N` (ревью 57be83a, п. 2–3). Полный список — по перечислению
        // папки, не по номерам подряд; ошибка перечисления или чтения останавливает ротацию
        // до изменения ключей. Эпоха файла считается установленной ТОЛЬКО если файл прошёл
        // проверку тега (заголовок — часть AAD). Иначе эпоху не знаем: остаются все ключи.
        // Сами файлы не меняются и не удаляются.
        let mut keep = vec![target];
        let mut keep_all = false;
        let mut quarantined: Vec<String> = self.list_dir()?.into_iter().filter(|n| is_quarantined(n) || n == SHIFT_TMP).collect();
        quarantined.sort();
        for qname in quarantined {
            let qp = self.path(&qname);
            let bytes = match retry(&mut self.fs, &delays, "ротация: чтение отложенного файла", |fs| fs.read(&qp, MAX_FILE)) {
                Ok(b) => Some(b),
                Err(VaultError::Io { kind: io::ErrorKind::InvalidData, .. }) => None,
                Err(e) => return Err(e),
            };
            match bytes.as_deref().map(|b| check_file(&self.ring, b, false)) {
                Some(Ok((h, _))) => {
                    if !keep.contains(&h.epoch) {
                        keep.push(h.epoch);
                    }
                }
                _ => keep_all = true,
            }
            report.kept_for.push(qname);
        }
        if keep_all {
            keep = self.ring.keys.iter().map(|(e, _)| *e).collect();
        }

        // Набор ключей меняется последним шагом и одной записью.
        let mut ring = self.ring.clone();
        report.old_keys_removed = ring.keys.iter().map(|(e, _)| *e).filter(|e| !keep.contains(e)).collect();
        report.old_keys_kept = keep.iter().copied().filter(|e| *e != target).collect();
        ring.keys.retain(|(e, _)| keep.contains(e));
        ring.rotating = 0;
        self.store_ring(ring)?;
        Ok(report)
    }

    #[cfg(test)]
    pub(crate) fn index_mut(&mut self) -> &mut Index {
        &mut self.index
    }

    #[cfg(test)]
    pub(crate) fn ring(&self) -> &Keyring {
        &self.ring
    }
}

#[cfg(test)]
pub(crate) mod testkit {
    //! Файловая система в памяти с имитацией сбоев. Доказывает правильность логики Atom
    //! при любых исходах операций, но НЕ поведение NTFS при настоящем отключении питания.
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Crash {
        /// Операция N не выполнена, процесс остановлен.
        Before,
        /// Операция N выполнена, процесс остановлен сразу после неё.
        After,
        /// Неатомарный исход (то, чего атомарная ФС дать не должна): цель — половина данных.
        TornTruncate,
        /// Цель заполнена нулями.
        TornZero,
        /// Переименование: старая цель удалена, новая не появилась (источник остался).
        TornMissing,
        /// Переименование: цель записана, источник не удалён (оба имени есть).
        TornBoth,
    }

    /// Постоянная или временная ошибка на операции с файлом, имя которого кончается на `name`.
    #[derive(Clone, Debug)]
    pub struct Rule {
        pub op: &'static str,
        pub name: &'static str,
        pub code: i32,
        pub times: usize,
        /// Сколько подходящих операций пропустить без ошибки, прежде чем правило сработает.
        pub after: usize,
    }

    pub type Files = Rc<RefCell<BTreeMap<PathBuf, Vec<u8>>>>;

    #[derive(Clone, Default)]
    pub struct MemFs {
        pub files: Files,
        pub ops: usize,
        pub crash_at: Option<(usize, Crash)>,
        pub crashed: bool,
        pub rules: Vec<Rule>,
    }

    impl MemFs {
        pub fn new() -> Self {
            MemFs::default()
        }
        /// Та же «диск», чистое состояние процесса (перезапуск).
        pub fn restart(&self) -> Self {
            MemFs { files: self.files.clone(), ..Default::default() }
        }
        /// Независимая копия диска.
        pub fn snapshot(&self) -> Files {
            Rc::new(RefCell::new(self.files.borrow().clone()))
        }
        fn crash_err() -> io::Error {
            io::Error::other("тестовый сбой: процесс остановлен")
        }
        /// Учёт операции: сбой или ошибка по правилу.
        fn begin(&mut self, op: &'static str, path: &Path) -> io::Result<Option<Crash>> {
            if self.crashed {
                return Err(Self::crash_err());
            }
            let n = self.ops;
            self.ops += 1;
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            for r in self.rules.iter_mut() {
                if r.op == op && name.ends_with(r.name) && r.times > 0 {
                    if r.after > 0 {
                        r.after -= 1;
                        continue;
                    }
                    r.times -= 1;
                    return Err(io::Error::from_raw_os_error(r.code));
                }
            }
            match self.crash_at {
                Some((at, mode)) if at == n => {
                    self.crashed = true;
                    if mode == Crash::Before {
                        return Err(Self::crash_err());
                    }
                    Ok(Some(mode))
                }
                _ => Ok(None),
            }
        }
    }

    impl FsOps for MemFs {
        fn read(&mut self, path: &Path, max: u64) -> io::Result<Vec<u8>> {
            let c = self.begin("read", path)?;
            let r = self.files.borrow().get(path).cloned().ok_or_else(|| io::Error::from(io::ErrorKind::NotFound));
            if c.is_some() {
                return Err(Self::crash_err());
            }
            let b = r?;
            if b.len() as u64 > max {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "больше предела"));
            }
            Ok(b)
        }
        fn write_synced(&mut self, path: &Path, data: &[u8]) -> io::Result<()> {
            let c = self.begin("write", path)?;
            let stored = match c {
                Some(Crash::TornTruncate) | Some(Crash::TornMissing) | Some(Crash::TornBoth) => data[..data.len() / 2].to_vec(),
                Some(Crash::TornZero) => vec![0; data.len()],
                _ => data.to_vec(),
            };
            self.files.borrow_mut().insert(path.to_path_buf(), stored);
            if c.is_some() {
                return Err(Self::crash_err());
            }
            Ok(())
        }
        fn copy_synced(&mut self, from: &Path, to: &Path) -> io::Result<()> {
            let c = self.begin("copy", to)?;
            let src = self.files.borrow().get(from).cloned().ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            let stored = match c {
                Some(Crash::TornTruncate) | Some(Crash::TornMissing) | Some(Crash::TornBoth) => src[..src.len() / 2].to_vec(),
                Some(Crash::TornZero) => vec![0; src.len()],
                _ => src,
            };
            self.files.borrow_mut().insert(to.to_path_buf(), stored);
            if c.is_some() {
                return Err(Self::crash_err());
            }
            Ok(())
        }
        fn rename_replace(&mut self, from: &Path, to: &Path) -> io::Result<()> {
            let c = self.begin("rename", from)?;
            // Правило "rename-after": операция выполнена, но вернула ошибку.
            let name = from.file_name().unwrap().to_string_lossy().to_string();
            let lie = self.rules.iter_mut().find(|r| r.op == "rename-after" && name.ends_with(r.name) && r.times > 0).map(|r| {
                r.times -= 1;
                r.code
            });
            let mut files = self.files.borrow_mut();
            let src = files.get(from).cloned().ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
            match c {
                None | Some(Crash::After) => {
                    files.remove(from);
                    files.insert(to.to_path_buf(), src);
                }
                Some(Crash::TornTruncate) => {
                    files.remove(from);
                    files.insert(to.to_path_buf(), src[..src.len() / 2].to_vec());
                }
                Some(Crash::TornZero) => {
                    files.remove(from);
                    files.insert(to.to_path_buf(), vec![0; src.len()]);
                }
                Some(Crash::TornMissing) => {
                    files.remove(to);
                }
                Some(Crash::TornBoth) => {
                    files.insert(to.to_path_buf(), src);
                }
                Some(Crash::Before) => unreachable!(),
            }
            drop(files);
            if c.is_some() {
                return Err(Self::crash_err());
            }
            if let Some(code) = lie {
                return Err(io::Error::from_raw_os_error(code));
            }
            Ok(())
        }
        fn remove(&mut self, path: &Path) -> io::Result<()> {
            let c = self.begin("remove", path)?;
            self.files.borrow_mut().remove(path);
            if c.is_some() {
                return Err(Self::crash_err());
            }
            Ok(())
        }
        fn exists(&mut self, path: &Path) -> io::Result<bool> {
            // Правило "exists": код 0 — «нет», хотя файл есть; иначе — ошибка с этим кодом.
            // Сами проверки наличия операциями с диском не считаются.
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            for r in self.rules.iter_mut().filter(|r| r.op == "exists" && name.ends_with(r.name)) {
                if r.code == 0 {
                    return Ok(false);
                }
                if r.after > 0 {
                    r.after -= 1;
                } else if r.times > 0 {
                    r.times = r.times.saturating_sub(1);
                    return Err(io::Error::from_raw_os_error(r.code));
                }
            }
            Ok(self.files.borrow().contains_key(path))
        }
        fn list(&mut self, dir: &Path) -> io::Result<Vec<String>> {
            let c = self.begin("list", dir)?;
            if c.is_some() {
                return Err(Self::crash_err());
            }
            Ok(self.files.borrow().keys().filter(|p| p.parent() == Some(dir)).map(|p| p.file_name().unwrap().to_string_lossy().to_string()).collect())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::*;
    use super::*;
    use crate::vault::crypto::tests::ScriptRng;
    use crate::vault::testing::MemKeyring;
    use std::cell::RefCell;
    use std::rc::Rc;

    type V = Vault<MemFs, MemKeyring>;

    fn dir() -> PathBuf {
        PathBuf::from("/vault")
    }

    fn rng() -> Box<dyn RandomSource> {
        Box::new(crate::vault::OsRandom)
    }

    fn new_vault(fs: &MemFs, ring: &MemKeyring) -> V {
        let mut v = V::create(fs.clone(), ring.clone(), dir(), rng()).unwrap();
        v.retry_delays = [Duration::ZERO; 3];
        v
    }

    fn reopen(fs: &MemFs, ring: &MemKeyring) -> Result<(V, OpenReport), VaultError> {
        V::open_fast(fs.restart(), MemKeyring { saved: ring.saved.clone(), stores: ring.stores.clone(), ..Default::default() }, dir(), rng())
    }

    /// Ожидаемые данные: (сайт, логин, пароль).
    fn content(v: &V) -> Vec<(String, String, Vec<u8>)> {
        let mut out: Vec<_> = v.entries().into_iter().map(|m| (m.origin.clone(), m.username.clone(), v.reveal(m.id).unwrap().to_vec())).collect();
        out.sort();
        out
    }

    fn deep(ring: &MemKeyring) -> MemKeyring {
        MemKeyring { saved: Rc::new(RefCell::new(ring.saved.borrow().clone())), stores: Rc::new(RefCell::new(0)), ..Default::default() }
    }

    fn names(fs: &MemFs) -> Vec<String> {
        fs.files.borrow().keys().map(|p| p.file_name().unwrap().to_string_lossy().to_string()).collect()
    }

    #[test]
    fn create_add_save_reopen() {
        let fs = MemFs::new();
        let ring = MemKeyring::default();
        let mut v = new_vault(&fs, &ring);
        let a = v.add_entry("https://a.example", "alice", "", b"pw-a", 1).unwrap();
        v.add_entry("https://b.example", "bob", "note", b"pw-b", 1).unwrap();
        v.save().unwrap();
        let (v2, rep) = reopen(&fs, &ring).unwrap();
        assert_eq!(content(&v2), content(&v));
        assert_eq!(rep.generation, 2);
        assert!(!rep.rollback_warning);
        assert_eq!(&v2.reveal(a).unwrap()[..], b"pw-a");
    }

    #[test]
    fn history_and_revisions() {
        let fs = MemFs::new();
        let ring = MemKeyring::default();
        let mut v = new_vault(&fs, &ring);
        let id = v.add_entry("https://a.example", "alice", "", b"p0", 1).unwrap();
        for i in 1..=7u8 {
            v.set_password(id, format!("p{i}").as_bytes(), 2).unwrap();
        }
        assert_eq!(&v.reveal(id).unwrap()[..], b"p7");
        assert_eq!(v.entries()[0].history_len, 5);
        for slot in 1..=5 {
            assert_eq!(&v.reveal_history(id, slot).unwrap()[..], format!("p{}", 7 - slot).as_bytes());
        }
        v.save().unwrap();
        let (v2, _) = reopen(&fs, &ring).unwrap();
        assert_eq!(&v2.reveal_history(id, 5).unwrap()[..], b"p2");
        // Смена сайта: пароли перезапечатаны под новый AAD и читаются.
        let mut v2 = v2;
        v2.update_entry(id, "https://new.example", "alice2", "n", 3).unwrap();
        assert_eq!(&v2.reveal(id).unwrap()[..], b"p7");
        assert_eq!(&v2.reveal_history(id, 1).unwrap()[..], b"p6");
    }

    #[test]
    fn ciphertexts_cannot_be_moved() {
        let fs = MemFs::new();
        let ring = MemKeyring::default();
        let mut v = new_vault(&fs, &ring);
        let a = v.add_entry("https://a.example", "alice", "", b"pw-a", 1).unwrap();
        let b = v.add_entry("https://a.example", "bob", "", b"pw-b", 1).unwrap();
        v.set_password(a, b"pw-a2", 2).unwrap();
        let (ia, ib) = (0, 1);
        // Между записями (тот же сайт — разделяет ключ записи).
        let sa = v.index_mut().entries[ia].secret.clone();
        let sb = v.index_mut().entries[ib].secret.clone();
        v.index_mut().entries[ia].secret = sb.clone();
        assert_eq!(v.reveal(a), Err(VaultError::Auth));
        v.index_mut().entries[ia].secret = sa.clone();
        // Тот же шифротекст, но AAD «правильный» для чужой записи: ключ другой — не откроется.
        let k_b = v.keys.entry_key(&v.vault_id, &b.0);
        let aad_a = secret_aad(&v.vault_id, &a.0, "https://a.example", 0, sa.rev);
        assert_eq!(crypto::open(&k_b, &sa.nonce, &sa.ct, &aad_a), Err(VaultError::Auth));
        // Текущий ↔ история.
        let h1 = v.index_mut().entries[ia].history[0].clone();
        v.index_mut().entries[ia].secret = Sealed { rev: sa.rev, ..h1.clone() };
        assert_eq!(v.reveal(a), Err(VaultError::Auth));
        v.index_mut().entries[ia].secret = sa.clone();
        // Прежний шифротекст на место текущего (старая ревизия).
        v.index_mut().entries[ia].secret = Sealed { rev: sa.rev, ..h1 };
        assert_eq!(v.reveal(a), Err(VaultError::Auth));
        v.index_mut().entries[ia].secret = sa;
        // Другой сайт.
        v.index_mut().entries[ia].origin = "https://evil.example".into();
        assert_eq!(v.reveal(a), Err(VaultError::Auth));
        // Шифротекст из другого хранилища.
        let fs2 = MemFs::new();
        let ring2 = MemKeyring::default();
        let mut other = new_vault(&fs2, &ring2);
        let o = other.add_entry("https://a.example", "alice", "", b"x", 1).unwrap();
        let foreign = other.index_mut().entries[0].secret.clone();
        let _ = o;
        v.index_mut().entries[ia].origin = "https://a.example".into();
        v.index_mut().entries[ia].secret = foreign;
        assert_eq!(v.reveal(a), Err(VaultError::Auth));
    }

    #[test]
    fn foreign_key_cannot_open_file() {
        let fs = MemFs::new();
        let ring = MemKeyring::default();
        let mut v = new_vault(&fs, &ring);
        v.add_entry("https://a.example", "a", "", b"p", 1).unwrap();
        v.save().unwrap();
        // Подменить ключ эпохи 1 в наборе на чужой: файл не откроется как повреждённый? Нет —
        // при чужом ключе тег не сходится; это «повреждение», файл переименовывается, не удаляется.
        let mut r = ring.saved.borrow().clone().unwrap();
        r.keys[0].1 = RootKey::from_bytes([9u8; 32]);
        let other = MemKeyring::default();
        *other.saved.borrow_mut() = Some(r);
        let before = fs.files.borrow().len();
        let res = V::open_fast(fs.restart(), other, dir(), rng());
        assert_eq!(res.unwrap_err(), VaultError::NoReadableVault);
        assert_eq!(fs.files.borrow().len(), before, "ни один файл не удалён");
        assert!(names(&fs).iter().any(|n| n.contains(".corrupt-")));
    }

    #[test]
    fn key_missing_is_not_corruption() {
        let fs = MemFs::new();
        let ring = MemKeyring::default();
        let mut v = new_vault(&fs, &ring);
        v.save().unwrap();
        let mut r = ring.saved.borrow().clone().unwrap();
        r.keys[0].0 = 7; // ключа эпохи 1 нет
        let other = MemKeyring::default();
        *other.saved.borrow_mut() = Some(r);
        let snap = fs.snapshot();
        assert_eq!(V::open_fast(fs.restart(), other, dir(), rng()).unwrap_err(), VaultError::KeyMissing(1));
        assert_eq!(*fs.files.borrow(), *snap.borrow(), "файлы не тронуты");
    }

    #[test]
    fn nonce_repeats_are_rejected() {
        // Д16, п. 1: генератор дважды отдаёт nonce, уже занятый в записи.
        let fs = MemFs::new();
        let ring = MemKeyring::default();
        let mut v = new_vault(&fs, &ring);
        let id = v.add_entry("https://a.example", "a", "", b"p0", 1).unwrap();
        let taken = v.index_mut().entries[0].secret.nonce;
        let mut script = ScriptRng::new();
        script.script = vec![taken.to_vec(), taken.to_vec()];
        v.rng = Box::new(script);
        v.set_password(id, b"p1", 2).unwrap();
        let e = &v.index_mut().entries[0];
        let all: Vec<_> = std::iter::once(e.secret.nonce).chain(e.history.iter().map(|s| s.nonce)).collect();
        let mut dedup = all.clone();
        dedup.sort();
        dedup.dedup();
        assert_eq!(all.len(), dedup.len(), "в записи нет одинаковых nonce");
        assert!(!all.contains(&taken) || e.history.iter().all(|s| s.nonce != taken) || e.secret.nonce != taken);
        assert_eq!(&v.reveal(id).unwrap()[..], b"p1");
        // Д16, п. 2: nonce индекса не повторяет nonce текущего файла.
        let main_nonce = v.known_index_nonces[0];
        let mut script = ScriptRng::new();
        script.script = vec![main_nonce.to_vec()];
        v.rng = Box::new(script);
        v.save().unwrap();
        let bytes = fs.files.borrow().get(&dir().join(MAIN)).cloned().unwrap();
        assert_ne!(Header::parse(&bytes).unwrap().nonce, main_nonce);
    }

    #[test]
    fn rng_failure_changes_nothing() {
        let fs = MemFs::new();
        let ring = MemKeyring::default();
        let mut v = new_vault(&fs, &ring);
        let id = v.add_entry("https://a.example", "a", "", b"p0", 1).unwrap();
        v.save().unwrap();
        let snap = fs.snapshot();
        let mut broken = ScriptRng::new();
        broken.fail = true;
        v.rng = Box::new(broken);
        assert_eq!(v.set_password(id, b"p1", 2), Err(VaultError::Rng));
        assert_eq!(v.save(), Err(VaultError::Rng));
        assert_eq!(v.add_entry("https://b.example", "b", "", b"x", 1), Err(VaultError::Rng));
        assert_eq!(v.rotate(), Err(VaultError::Rng));
        assert_eq!(*fs.files.borrow(), *snap.borrow(), "на диске ничего не изменилось");
        assert_eq!(&v.reveal(id).unwrap()[..], b"p0");
    }

    /// Прогнать действие со сбоем на каждой операции по очереди и проверить, что после
    /// «перезапуска» хранилище открывается и содержит либо старые, либо новые данные.
    fn crash_matrix(
        prepare: impl Fn() -> (MemFs, MemKeyring, Vec<(String, String, Vec<u8>)>),
        act: impl Fn(&mut V) -> Result<(), VaultError>,
        mode: Crash,
        pending_ok: bool,
    ) -> (usize, usize) {
        let (fs0, ring0, old) = prepare();
        // Сколько операций у действия без сбоя и каков результат.
        let new = {
            let fs = MemFs { files: fs0.snapshot(), ..Default::default() };
            let ring = deep(&ring0);
            let (mut v, _) = reopen(&fs, &ring).unwrap();
            act(&mut v).unwrap();
            content(&v)
        };
        let mut n = 0;
        let mut pending = 0;
        loop {
            let files = fs0.snapshot();
            let ring = deep(&ring0);
            let fs = MemFs { files: files.clone(), ..Default::default() };
            let (mut v, _) = reopen(&fs, &ring).unwrap();
            // Сбой начинается с операции действия: счётчик операций открытия уже учтён.
            let start = v.fs.ops;
            v.fs.crash_at = Some((start + n, mode));
            let r = act(&mut v);
            let crashed = v.fs.crashed;
            drop(v);
            if !crashed {
                assert!(r.is_ok(), "без сбоя действие должно пройти");
                return (n, pending);
            }
            let disk = MemFs { files, ..Default::default() };
            let (v2, rep) = reopen(&disk, &ring).unwrap_or_else(|e| panic!("{mode:?}, операция {n}: не открылось: {e}"));
            let got = content(&v2);
            assert!(got == old || got == new, "{mode:?}, операция {n}: данные не совпали ни со старыми, ни с новыми");
            assert!(!rep.rollback_warning, "{mode:?}, операция {n}: ложное предупреждение об откате");
            assert!(!names(&disk).iter().any(|f| f.ends_with(".tmp")), "{mode:?}, операция {n}: остался .tmp: {:?}", names(&disk));
            match &rep.rotation_pending {
                None => assert!(v2.ring().rotating == 0),
                Some(e) => {
                    // Ротация остановлена из-за неоднозначного файла: допустимо только с
                    // диагностикой, и все ключи на месте — ни один не удалён молча.
                    assert!(pending_ok, "{mode:?}, операция {n}: ротация не доведена: {e}");
                    assert!(matches!(e, VaultError::RotationBlocked { .. }), "{mode:?}, операция {n}: {e}");
                    let r = ring.saved.borrow().clone().unwrap();
                    assert!(r.rotating != 0 && r.keys.len() == ring0.saved.borrow().as_ref().unwrap().keys.len() + 1);
                    pending += 1;
                }
            }
            n += 1;
        }
    }

    fn prepared() -> (MemFs, MemKeyring, Vec<(String, String, Vec<u8>)>) {
        let fs = MemFs::new();
        let ring = MemKeyring::default();
        let mut v = new_vault(&fs, &ring);
        let a = v.add_entry("https://a.example", "alice", "", b"pw-a", 1).unwrap();
        v.save().unwrap();
        v.set_password(a, b"pw-a1", 2).unwrap();
        v.add_entry("https://b.example", "bob", "", b"pw-b", 2).unwrap();
        v.save().unwrap();
        v.add_entry("https://c.example", "carol", "", b"pw-c", 3).unwrap();
        v.save().unwrap();
        v.save().unwrap(); // теперь заняты .1, .2, .3
        let c = content(&v);
        (fs, ring, c)
    }

    #[test]
    fn crash_during_save_at_every_step() {
        let act = |v: &mut V| -> Result<(), VaultError> {
            v.add_entry("https://d.example", "dave", "", b"pw-d", 4)?;
            v.save().map(|_| ())
        };
        for mode in [Crash::Before, Crash::After, Crash::TornTruncate, Crash::TornZero, Crash::TornMissing, Crash::TornBoth] {
            let (ops, _) = crash_matrix(prepared, act, mode, false);
            println!("сохранение, сбой {mode:?}: проверено точек сбоя {ops}");
            assert!(ops >= 8, "сохранение — не меньше 8 файловых операций, получено {ops}");
        }
    }

    #[test]
    fn crash_during_rotation_at_every_step() {
        let act = |v: &mut V| -> Result<(), VaultError> { v.rotate().map(|_| ()) };
        for mode in [Crash::Before, Crash::After, Crash::TornTruncate, Crash::TornZero, Crash::TornMissing, Crash::TornBoth] {
            let (ops, pending) = crash_matrix(prepared, act, mode, true);
            println!("ротация, сбой {mode:?}: проверено точек сбоя {ops}, из них ротация остановлена с сохранением ключей: {pending}");
            if matches!(mode, Crash::Before | Crash::After) {
                assert_eq!(pending, 0, "при атомарных исходах ротация всегда доводится");
            }
            assert!(ops >= 20, "ротация — не меньше 20 файловых операций, получено {ops}");
        }
        // Итог ротации без сбоя: все файлы на новой эпохе, старый ключ убран.
        let (fs, ring, before) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        let rep = v.rotate().unwrap();
        assert_eq!((rep.from_epoch, rep.to_epoch, rep.generations_resealed), (1, 2, 3));
        assert_eq!(rep.old_keys_removed, vec![1]);
        let r = ring.saved.borrow().clone().unwrap();
        assert_eq!(r.keys.iter().map(|(e, _)| *e).collect::<Vec<_>>(), vec![2]);
        for name in [MAIN, GENS[0], GENS[1], GENS[2]] {
            let b = fs.files.borrow().get(&dir().join(name)).cloned().unwrap();
            assert_eq!(Header::parse(&b).unwrap().epoch, 2, "{name}");
        }
        assert_eq!(content(&v), before);
    }

    #[test]
    fn keyring_failures_during_rotation() {
        // Шаг 1: набор ключей не записался — ротации нет, ничего не изменилось.
        let (fs, ring, before) = prepared();
        let snap = fs.snapshot();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        let stores = *ring.stores.borrow();
        v.ring_store.fail_store_at = Some(stores);
        assert!(v.rotate().is_err());
        assert_eq!(*fs.files.borrow(), *snap.borrow(), "файлы не тронуты, раз новый ключ не сохранён");
        assert_eq!(ring.saved.borrow().as_ref().unwrap().rotating, 0);
        // Шаг 1: записался, но процесс упал сразу после — при открытии ротация доводится.
        let (fs, ring, before2) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.ring_store.crash_after_store_at = Some(*ring.stores.borrow());
        assert!(v.rotate().is_err());
        drop(v);
        let (v2, rep) = reopen(&fs, &ring).unwrap();
        assert!(rep.rotation_resumed);
        assert_eq!(v2.epoch(), 2);
        assert_eq!(content(&v2), before2);
        // Шаг 5: файлы перешифрованы, но итоговый набор не записался — оба ключа остаются,
        // всё читается, следующая попытка завершает ротацию.
        let (fs, ring, _) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.ring_store.fail_store_at = Some(*ring.stores.borrow() + 1);
        assert!(v.rotate().is_err());
        drop(v);
        assert_eq!(ring.saved.borrow().as_ref().unwrap().keys.len(), 2);
        let (v3, rep) = reopen(&fs, &ring).unwrap();
        assert!(rep.rotation_resumed);
        assert_eq!(ring.saved.borrow().as_ref().unwrap().keys.len(), 1);
        assert_eq!(content(&v3), before);
    }

    #[test]
    fn api_errors_at_each_save_step() {
        // Временные ошибки (32 — файл занят): повтор и успех.
        let (fs, ring, _) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![
            Rule { op: "rename", name: "vault.atv.tmp", code: 32, times: 2, after: 0 },
            Rule { op: "write", name: "vault.atv.tmp", code: 33, times: 1, after: 0 },
        ];
        v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
        assert!(v.save().is_ok());
        // Диск полон на шаге 1: .tmp удалён, vault.atv прежний, изменения в памяти.
        let (fs, ring, before) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![Rule { op: "write", name: "vault.atv.tmp", code: 112, times: usize::MAX, after: 0 }];
        v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
        assert!(matches!(v.save(), Err(VaultError::Io { code: Some(112), .. })));
        assert_eq!(v.len(), 4, "изменение осталось в памяти");
        drop(v);
        assert!(!names(&fs).contains(&MAIN_TMP.to_string()));
        assert_eq!(content(&reopen(&fs, &ring).unwrap().0), before);
        // Сдвиг .2 → .3 не удаётся (постоянно): сохранение проходит, история не сдвинута.
        let (fs, ring, _) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![Rule { op: "rename", name: "vault.atv.2", code: 5, times: usize::MAX, after: 0 }];
        v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
        let rep = v.save().unwrap();
        assert!(!rep.backup_copied && !rep.notes.is_empty());
        assert_eq!(reopen(&fs, &ring).unwrap().0.len(), 4);
        // Копия в .1 не удаётся: сохранение проходит.
        let (fs, ring, _) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![Rule { op: "copy", name: "vault.atv.1.tmp", code: 112, times: usize::MAX, after: 0 }];
        v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
        let rep = v.save().unwrap();
        assert!(!rep.backup_copied);
        assert!(!names(&fs).contains(&"vault.atv.1.tmp".to_string()));
        // Замена vault.atv не удаётся: ошибка, проверенный .tmp остаётся и доводится при запуске.
        let (fs, ring, _) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![Rule { op: "rename", name: "vault.atv.tmp", code: 5, times: usize::MAX, after: 0 }];
        v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
        let expect = content(&v);
        assert!(v.save().is_err());
        assert!(names(&fs).contains(&MAIN_TMP.to_string()));
        drop(v);
        let (v2, rep) = reopen(&fs, &ring).unwrap();
        assert!(rep.promoted_tmp);
        assert_eq!(content(&v2), expect);
        // vault.gen не пишется: сохранение проходит, ложного отката нет.
        let (fs, ring, _) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![Rule { op: "write", name: "vault.gen.tmp", code: 112, times: usize::MAX, after: 0 }];
        let rep = v.save().unwrap();
        assert!(!rep.gen_hint_written);
        assert!(!reopen(&fs, &ring).unwrap().1.rollback_warning);
    }

    #[test]
    fn corrupt_files_and_backup_generations() {
        let (fs, ring, before) = prepared();
        let total = fs.files.borrow().len();
        let main = dir().join(MAIN);
        // Испорчен vault.atv — открывается .1 (на одно сохранение старше), файл переименован.
        let expect_1 = {
            let disk = MemFs { files: fs.snapshot(), ..Default::default() };
            disk.files.borrow_mut().remove(&main);
            let g1 = dir().join(GENS[0]);
            let b = disk.files.borrow().get(&g1).cloned().unwrap();
            disk.files.borrow_mut().insert(main.clone(), b);
            disk.files.borrow_mut().remove(&g1);
            content(&reopen(&disk, &ring).unwrap().0)
        };
        let mut b = fs.files.borrow().get(&main).cloned().unwrap();
        let mid = b.len() / 2;
        b[mid] ^= 0xFF;
        fs.files.borrow_mut().insert(main.clone(), b);
        let (v, rep) = reopen(&fs, &ring).unwrap();
        assert_eq!(rep.recovered_from, Some(GENS[0]));
        assert_eq!(rep.renamed_corrupt, vec!["vault.atv.corrupt-1".to_string()]);
        assert_eq!(content(&v), expect_1);
        let _ = before; // в prepared() последние два сохранения одинаковы по содержимому
        assert!(fs.files.borrow().len() >= total, "ни один файл не удалён");
        // Испорчены vault.atv, .1 и .2 — открывается .3.
        let (fs, ring, _) = prepared();
        for name in [MAIN, GENS[0], GENS[1]] {
            fs.files.borrow_mut().get_mut(&dir().join(name)).unwrap()[70] ^= 1;
        }
        let (_, rep) = reopen(&fs, &ring).unwrap();
        assert_eq!(rep.recovered_from, Some(GENS[2]));
        assert_eq!(rep.renamed_corrupt.len(), 3);
        // Испорчено всё — ошибка, ничего не удалено, ничего не создано.
        let (fs, ring, _) = prepared();
        for name in [MAIN, GENS[0], GENS[1], GENS[2]] {
            fs.files.borrow_mut().get_mut(&dir().join(name)).unwrap().truncate(10);
        }
        let count = fs.files.borrow().len();
        assert_eq!(reopen(&fs, &ring).unwrap_err(), VaultError::NoReadableVault);
        assert_eq!(fs.files.borrow().len(), count);
        // Откат: старая копия положена на место текущей при свежем vault.gen — предупреждение.
        let (fs, ring, _) = prepared();
        let old = fs.files.borrow().get(&dir().join(GENS[2])).cloned().unwrap();
        fs.files.borrow_mut().insert(main, old);
        let (_, rep) = reopen(&fs, &ring).unwrap();
        assert!(rep.rollback_warning);
        // Посторонний vault.atv.tmp удаляется; обрывок копии в .1.tmp (начало vault.atv) — тоже.
        let (fs, ring, before) = prepared();
        fs.files.borrow_mut().insert(dir().join(MAIN_TMP), vec![1, 2, 3]);
        let torn = bytes_of(&fs, MAIN)[..100].to_vec();
        put(&fs, SHIFT_TMP, torn);
        let (v, rep) = reopen(&fs, &ring).unwrap();
        assert!(!rep.promoted_tmp);
        assert_eq!(content(&v), before);
        assert!(!names(&fs).iter().any(|n| n.ends_with(".tmp")));
    }

    #[test]
    fn crash_while_recovering_at_every_step() {
        // Состояние: проверенный vault.atv.tmp новее vault.atv (замена не удалась).
        let make = || {
            let (fs, ring, old) = prepared();
            let (mut v, _) = reopen(&fs, &ring).unwrap();
            v.fs.rules = vec![Rule { op: "rename", name: "vault.atv.tmp", code: 5, times: usize::MAX, after: 0 }];
            v.add_entry("https://d.example", "d", "", b"pw-d", 4).unwrap();
            let new = content(&v);
            assert!(v.save().is_err());
            (fs, ring, old, new)
        };
        for mode in [Crash::Before, Crash::After, Crash::TornTruncate, Crash::TornZero, Crash::TornMissing, Crash::TornBoth] {
            let mut n = 0;
            loop {
                let (fs, ring, old, new) = make();
                let mut crashing = fs.restart();
                crashing.crash_at = Some((n, mode));
                let r = V::open_fast(crashing, MemKeyring { saved: ring.saved.clone(), stores: ring.stores.clone(), ..Default::default() }, dir(), rng());
                let crashed = match &r {
                    Ok((v, _)) => v.fs.crashed,
                    Err(_) => true,
                };
                drop(r);
                if !crashed {
                    println!("восстановление, сбой {mode:?}: проверено точек сбоя {n}");
                    break;
                }
                let (v2, _) = reopen(&fs, &ring).unwrap_or_else(|e| panic!("{mode:?}, операция {n}: не открылось: {e}"));
                let got = content(&v2);
                assert!(got == old || got == new, "{mode:?}, операция {n}: данные не совпали");
                n += 1;
            }
            assert!(n >= 3);
        }
    }

    #[test]
    fn five_thousand_entries() {
        let fs = MemFs::new();
        let ring = MemKeyring::default();
        let mut v = new_vault(&fs, &ring);
        let mut ids = Vec::new();
        for i in 0..5000 {
            ids.push(v.add_entry(&format!("https://site{i}.example"), &format!("user{i}"), "", format!("pass-{i}").as_bytes(), 1).unwrap());
        }
        let t = std::time::Instant::now();
        v.save().unwrap();
        let save_ms = t.elapsed().as_millis();
        let t = std::time::Instant::now();
        let (v2, _) = reopen(&fs, &ring).unwrap();
        let open_ms = t.elapsed().as_millis();
        assert_eq!(v2.len(), 5000);
        assert_eq!(&v2.reveal(ids[4321]).unwrap()[..], b"pass-4321");
        let size = fs.files.borrow().get(&dir().join(MAIN)).unwrap().len();
        println!("5000 записей: сохранение {save_ms} мс, открытие {open_ms} мс, файл {size} байт");
        // Сохранение, когда .1–.3 заняты файлами по 5000 записей: каждое проверяется перед сдвигом.
        for _ in 0..3 {
            v.save().unwrap();
        }
        let t = std::time::Instant::now();
        v.save().unwrap();
        println!("5000 записей, .1–.3 заняты: сохранение {} мс", t.elapsed().as_millis());
        assert!(open_ms < 10_000, "открытие {open_ms} мс");
    }

    #[test]
    fn secrets_never_in_debug_errors_or_files() {
        const PW: &[u8] = b"S3cr3t-P@ss-Unique-4815";
        const USER: &str = "user-unique-162342";
        let fs = MemFs::new();
        let ring = MemKeyring::default();
        let mut v = new_vault(&fs, &ring);
        let id = v.add_entry("https://a.example", USER, "note-unique-77", PW, 1).unwrap();
        v.set_password(id, b"Second-Secret-9090", 2).unwrap();
        v.save().unwrap();
        let mut texts = vec![
            format!("{v:?}"),
            format!("{:?}", v.entries()),
            format!("{:?}", v.index_mut().entries),
            format!("{:?}", v.keys),
            format!("{:?}", ring.saved.borrow()),
            format!("{:?}", v.save()),
            format!("{:?}", v.rotate()),
            format!("{:?}", reopen(&fs, &ring).map(|(_, r)| r)),
        ];
        // Ошибки при порче: тег, формат, отказ генератора, ошибки файлов.
        v.index_mut().entries[0].origin = "https://x.example".into();
        let e1 = v.reveal(id).unwrap_err();
        let mut broken = ScriptRng::new();
        broken.fail = true;
        v.rng = Box::new(broken);
        let e2 = v.save().unwrap_err();
        v.fs.rules = vec![Rule { op: "write", name: "vault.atv.tmp", code: 112, times: usize::MAX, after: 0 }];
        for e in [e1, e2, VaultError::Io { step: "x", kind: io::ErrorKind::Other, code: Some(112) }] {
            texts.push(format!("{e:?}"));
            texts.push(e.to_string());
        }
        let all = texts.join("\n");
        for needle in ["S3cr3t", "Second-Secret", "user-unique", "note-unique"] {
            assert!(!all.contains(needle), "найдено «{needle}» в диагностике");
        }
        // На диске нет ни пароля, ни логина, ни заметки в открытом виде.
        for (path, bytes) in fs.files.borrow().iter() {
            for needle in [&PW[..], b"Second-Secret", USER.as_bytes(), b"note-unique"] {
                assert!(!bytes.windows(needle.len()).any(|w| w == needle), "открытые данные в {path:?}");
            }
        }
        // Ключи набора — тоже.
        let k = ring.saved.borrow().as_ref().unwrap().keys[0].1.expose().to_vec();
        for (_, bytes) in fs.files.borrow().iter() {
            assert!(!bytes.windows(32).any(|w| w == &k[..]), "корневой ключ на диске");
        }
    }

    #[test]
    fn empty_initialization_and_create_guard() {
        let fs = MemFs::new();
        let ring = MemKeyring::default();
        let _ = new_vault(&fs, &ring);
        assert_eq!(V::create(fs.restart(), ring.clone(), dir(), rng()).unwrap_err(), VaultError::AlreadyExists);
        // Сбой при создании: ключ сохранён, файла нет — открытие создаёт пустое и сообщает.
        let fs = MemFs::new();
        let ring = MemKeyring::default();
        let mut crashing = fs.clone();
        crashing.crash_at = Some((1, Crash::Before)); // 0 — список папки, 1 — запись первого файла
        assert!(V::create(crashing, ring.clone(), dir(), rng()).is_err());
        assert!(ring.saved.borrow().is_some());
        let (v, rep) = reopen(&fs, &ring).unwrap();
        assert!(rep.initialized_empty);
        assert!(v.is_empty());
    }

    // ---------- Ревью шага 1: ротация при повреждённых поколениях ----------

    /// Смещения полей заголовка (Д1): метка 0..8, версия 8..10, vault_id 10..26,
    /// эпоха 26..30, поколение 30..38, nonce 38..62.
    const OFF_VAULT_ID: usize = 10;
    const OFF_EPOCH: usize = 26;
    const OFF_GENERATION: usize = 30;

    fn bytes_of(fs: &MemFs, name: &str) -> Vec<u8> {
        fs.files.borrow().get(&dir().join(name)).cloned().unwrap()
    }

    fn epochs(ring: &MemKeyring) -> (Vec<u32>, u32) {
        let r = ring.saved.borrow().clone().unwrap();
        (r.keys.iter().map(|(e, _)| *e).collect(), r.rotating)
    }

    /// Испортить заданные файлы и проверить политику: ротация не начинается (новый ключ не
    /// создан, старый на месте), диск не изменён ни на байт, причина названа; повтор и
    /// повторное открытие дают то же, данные читаются.
    fn assert_rotation_blocked(case: &str, damage: &[(&'static str, &dyn Fn(&mut Vec<u8>))], expect_file: &str, expect: &dyn Fn(FileProblem) -> bool) {
        let (fs, ring, before) = prepared();
        for (name, f) in damage {
            let mut b = bytes_of(&fs, name);
            f(&mut b);
            fs.files.borrow_mut().insert(dir().join(name), b);
        }
        let (mut v, open_rep) = reopen(&fs, &ring).unwrap();
        assert!(open_rep.renamed_corrupt.is_empty(), "{case}: при целом vault.atv прошлые версии не переименовываются");
        let snap = fs.snapshot();
        let err = v.rotate().unwrap_err();
        let VaultError::RotationBlocked { file, problem } = err.clone() else {
            panic!("{case}: ожидалась остановка ротации, получено {err}")
        };
        println!("{case}: {err}");
        assert_eq!(file, expect_file, "{case}");
        assert!(expect(problem), "{case}: причина {problem:?}");
        assert_eq!(epochs(&ring), (vec![1], 0), "{case}: старый ключ на месте, ротация не начата");
        assert_eq!(*fs.files.borrow(), *snap.borrow(), "{case}: диск изменён");
        assert_eq!(content(&v), before, "{case}");
        assert_eq!(v.rotate().unwrap_err(), err, "{case}: повтор");
        assert_eq!(*fs.files.borrow(), *snap.borrow(), "{case}: диск изменён повтором");
        drop(v);
        let (v2, rep) = reopen(&fs, &ring).unwrap();
        assert!(rep.rotation_pending.is_none(), "{case}");
        assert_eq!(content(&v2), before, "{case}");
        assert_eq!(*fs.files.borrow(), *snap.borrow(), "{case}: диск изменён открытием");
    }

    #[test]
    fn rotation_keeps_old_key_when_generation_is_damaged() {
        let header_only = |p: FileProblem| p == FileProblem::Header;
        // 1. Повреждён только заголовок: метка (заголовок не разбирается) …
        assert_rotation_blocked("заголовок: метка", &[(GENS[1], &|b: &mut Vec<u8>| b[0] ^= 0xFF)], GENS[1], &header_only);
        // … версия формата …
        assert_rotation_blocked("заголовок: версия", &[(GENS[1], &|b: &mut Vec<u8>| b[8] = 9)], GENS[1], &header_only);
        // … поле поколения (заголовок разбирается, но он — AAD, тег не сходится) …
        assert_rotation_blocked("заголовок: поколение", &[(GENS[1], &|b: &mut Vec<u8>| b[OFF_GENERATION] ^= 1)], GENS[1], &|p| {
            p == FileProblem::Auth
        });
        // … идентификатор хранилища.
        assert_rotation_blocked("заголовок: vault_id", &[(GENS[1], &|b: &mut Vec<u8>| b[OFF_VAULT_ID] ^= 1)], GENS[1], &|p| {
            p == FileProblem::ForeignVault
        });
        // 2. Заголовок читается, тег не проходит: последний байт и байт шифротекста.
        assert_rotation_blocked("тег", &[(GENS[2], &|b: &mut Vec<u8>| *b.last_mut().unwrap() ^= 1)], GENS[2], &|p| p == FileProblem::Auth);
        assert_rotation_blocked("шифротекст", &[(GENS[0], &|b: &mut Vec<u8>| b[70] ^= 1)], GENS[0], &|p| p == FileProblem::Auth);
        // 3. Обрезан: внутри заголовка, ровно по заголовок, внутри тега, наполовину, до пустого.
        for cut in [10usize, 62, 62 + 8, 0] {
            let case = format!("обрезан до {cut}");
            assert_rotation_blocked(&case, &[(GENS[1], &move |b: &mut Vec<u8>| b.truncate(cut))], GENS[1], &header_only);
        }
        assert_rotation_blocked(
            "обрезан наполовину",
            &[(GENS[1], &|b: &mut Vec<u8>| {
                let n = b.len() / 2;
                b.truncate(n)
            })],
            GENS[1],
            &|p| p == FileProblem::Auth,
        );
        // 4. Неизвестная эпоха: заголовок цел, ключа эпохи 99 в наборе нет.
        assert_rotation_blocked(
            "неизвестная эпоха",
            &[(GENS[2], &|b: &mut Vec<u8>| b[OFF_EPOCH..OFF_EPOCH + 4].copy_from_slice(&99u32.to_le_bytes()))],
            GENS[2],
            &|p| p == FileProblem::UnknownEpoch(99),
        );
        // 5. Несколько поколений сразу: .1 — заголовок, .2 — обрезан, .3 — тег.
        assert_rotation_blocked(
            "повреждены .1, .2 и .3",
            &[
                (GENS[0], &|b: &mut Vec<u8>| b[0] ^= 0xFF),
                (GENS[1], &|b: &mut Vec<u8>| b.truncate(30)),
                (GENS[2], &|b: &mut Vec<u8>| *b.last_mut().unwrap() ^= 1),
            ],
            GENS[0],
            &header_only,
        );
        assert_rotation_blocked(
            "повреждены .2 и .3",
            &[(GENS[1], &|b: &mut Vec<u8>| b[OFF_GENERATION] ^= 1), (GENS[2], &|b: &mut Vec<u8>| b[OFF_EPOCH] = 77)],
            GENS[1],
            &|p| p == FileProblem::Auth,
        );
    }

    #[test]
    fn damage_during_started_rotation_keeps_both_keys() {
        // Шаг 1 выполнен (новый ключ записан), процесс упал; до следующего запуска .2
        // повредился. Доведение при открытии останавливается до шага 2: оба ключа на
        // месте, ни один файл не изменён, причина в отчёте открытия.
        for (case, damage, problem) in [
            ("заголовок", &(|b: &mut Vec<u8>| b[0] ^= 0xFF) as &dyn Fn(&mut Vec<u8>), FileProblem::Header),
            ("тег", &|b: &mut Vec<u8>| *b.last_mut().unwrap() ^= 1, FileProblem::Auth),
            ("обрезан", &|b: &mut Vec<u8>| b.truncate(40), FileProblem::Header),
            ("неизвестная эпоха", &|b: &mut Vec<u8>| b[OFF_EPOCH] = 99, FileProblem::UnknownEpoch(99)),
        ] {
            let (fs, ring, before) = prepared();
            let (mut v, _) = reopen(&fs, &ring).unwrap();
            v.ring_store.crash_after_store_at = Some(*ring.stores.borrow());
            assert!(v.rotate().is_err());
            drop(v);
            assert_eq!(epochs(&ring), (vec![1, 2], 2));
            let mut b = bytes_of(&fs, GENS[1]);
            damage(&mut b);
            fs.files.borrow_mut().insert(dir().join(GENS[1]), b);
            let snap = fs.snapshot();
            let (v2, rep) = reopen(&fs, &ring).unwrap();
            assert_eq!(rep.rotation_pending, Some(VaultError::RotationBlocked { file: GENS[1], problem }), "{case}");
            assert_eq!(epochs(&ring), (vec![1, 2], 2), "{case}");
            assert_eq!(*fs.files.borrow(), *snap.borrow(), "{case}: диск изменён");
            assert_eq!(content(&v2), before, "{case}");
        }
        // Повреждение появилось, когда текущий файл уже перешифрован (шаг 3 сделан): шаг 4
        // не трогает повреждённый файл, шаг 5 не удаляет старый ключ.
        let (fs, ring, before) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![Rule { op: "write", name: "vault.atv.2.rot.tmp", code: 112, times: 1, after: 0 }];
        assert!(v.rotate().is_err(), "шаг 4 прерван ошибкой записи");
        drop(v);
        assert_eq!(Header::parse(&bytes_of(&fs, MAIN)).unwrap().epoch, 2);
        fs.files.borrow_mut().get_mut(&dir().join(GENS[1])).unwrap()[70] ^= 1;
        let damaged = bytes_of(&fs, GENS[1]);
        let (v2, rep) = reopen(&fs, &ring).unwrap();
        assert_eq!(rep.rotation_pending, Some(VaultError::RotationBlocked { file: GENS[1], problem: FileProblem::Auth }));
        assert_eq!(epochs(&ring), (vec![1, 2], 2));
        assert_eq!(bytes_of(&fs, GENS[1]), damaged);
        assert_eq!(Header::parse(&bytes_of(&fs, GENS[2])).unwrap().epoch, 2, ".3 перешифрован");
        assert_eq!(content(&v2), before);
    }

    #[test]
    fn blocked_rotation_completes_once_state_is_unambiguous() {
        // Повреждённый .2 убран владельцем (отдельное решение, не автоматика) — ротация
        // доводится, и только теперь старый ключ удаляется.
        let (fs, ring, before) = prepared();
        fs.files.borrow_mut().get_mut(&dir().join(GENS[1])).unwrap()[0] ^= 0xFF;
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        assert!(matches!(v.rotate(), Err(VaultError::RotationBlocked { .. })));
        fs.files.borrow_mut().remove(&dir().join(GENS[1]));
        let rep = v.rotate().unwrap();
        assert_eq!(rep.old_keys_removed, vec![1]);
        assert_eq!(epochs(&ring), (vec![2], 0));
        assert_eq!(content(&v), before);
    }

    #[test]
    fn read_error_during_final_check_keeps_keys() {
        // Шаг 4 читает .2 успешно, проверка шага 5 — ошибка устройства. Ключи не трогаются.
        let (fs, ring, before) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![Rule { op: "read", name: "vault.atv.2", code: 1117, times: 1, after: 1 }];
        let err = v.rotate().unwrap_err();
        assert!(matches!(err, VaultError::Io { code: Some(1117), .. }), "{err}");
        assert_eq!(epochs(&ring), (vec![1, 2], 2));
        drop(v);
        let (v2, rep) = reopen(&fs, &ring).unwrap();
        assert!(rep.rotation_resumed);
        assert_eq!(epochs(&ring), (vec![2], 0));
        assert_eq!(content(&v2), before);
    }

    fn put(fs: &MemFs, name: &str, bytes: Vec<u8>) {
        fs.files.borrow_mut().insert(dir().join(name), bytes);
    }

    #[test]
    fn quarantine_epoch_needs_authentication() {
        // Исходное состояние: набор ключей [1, 2], vault.atv.corrupt-1 — целый файл эпохи 1
        // (подтверждён тегом), поэтому первая ротация ключ 1 оставила.
        let setup = || {
            let (fs, ring, _) = prepared();
            let valid_e1 = bytes_of(&fs, GENS[2]);
            put(&fs, "vault.atv.corrupt-1", valid_e1.clone());
            let (mut v, _) = reopen(&fs, &ring).unwrap();
            let r = v.rotate().unwrap();
            assert_eq!((r.old_keys_removed, epochs(&ring)), (vec![], (vec![1, 2], 0)));
            (fs, ring, v, valid_e1)
        };
        let cases: [(&str, &dyn Fn(&mut Vec<u8>), Vec<u32>); 5] = [
            ("полностью целый, эпоха 1 подтверждена", &|_| {}, vec![1, 3]),
            ("тег повреждён, заголовок цел", &|b| *b.last_mut().unwrap() ^= 1, vec![1, 2, 3]),
            ("эпоха подменена на существующую 2", &|b| b[OFF_EPOCH..OFF_EPOCH + 4].copy_from_slice(&2u32.to_le_bytes()), vec![1, 2, 3]),
            ("эпоха подменена на неизвестную 99", &|b| b[OFF_EPOCH..OFF_EPOCH + 4].copy_from_slice(&99u32.to_le_bytes()), vec![1, 2, 3]),
            ("заголовок не разбирается", &|b| b[0] ^= 0xFF, vec![1, 2, 3]),
        ];
        for (case, damage, expect) in cases {
            let (fs, ring, mut v, mut q) = setup();
            damage(&mut q);
            put(&fs, "vault.atv.corrupt-1", q.clone());
            let r = v.rotate().unwrap();
            println!("{case}: ключи после ротации {:?}, удалены {:?}", epochs(&ring).0, r.old_keys_removed);
            assert_eq!(epochs(&ring), (expect, 0), "{case}");
            assert_eq!(r.kept_for, vec!["vault.atv.corrupt-1".to_string()], "{case}");
            assert_eq!(bytes_of(&fs, "vault.atv.corrupt-1"), q, "{case}: отложенный файл изменён");
        }
    }

    #[test]
    fn quarantine_numbers_with_gaps_are_all_found() {
        // Есть только corrupt-5 (номеров 1–4 нет) — целый файл эпохи 1: ключ 1 остаётся.
        let (fs, ring, _) = prepared();
        put(&fs, "vault.atv.corrupt-5", bytes_of(&fs, GENS[2]));
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        let r = v.rotate().unwrap();
        assert_eq!(r.kept_for, vec!["vault.atv.corrupt-5".to_string()]);
        assert_eq!(epochs(&ring), (vec![1, 2], 0));
        // corrupt-2 и corrupt-5 без 1, 3, 4, плюс vault.atv.1.corrupt-7: найдены все три;
        // у corrupt-5 заголовок испорчен — остаются все ключи.
        let (fs, ring, _) = prepared();
        let ok = bytes_of(&fs, GENS[2]);
        let mut bad = ok.clone();
        bad[0] ^= 0xFF;
        put(&fs, "vault.atv.corrupt-2", ok.clone());
        put(&fs, "vault.atv.corrupt-5", bad.clone());
        put(&fs, "vault.atv.1.corrupt-7", ok.clone());
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.rotate().unwrap();
        let r = v.rotate().unwrap();
        assert_eq!(r.kept_for, vec!["vault.atv.1.corrupt-7".to_string(), "vault.atv.corrupt-2".to_string(), "vault.atv.corrupt-5".to_string()]);
        assert_eq!(epochs(&ring), (vec![1, 2, 3], 0));
        assert_eq!((bytes_of(&fs, "vault.atv.corrupt-2"), bytes_of(&fs, "vault.atv.corrupt-5")), (ok, bad));
        // Посторонние имена не считаются отложенными файлами.
        for n in ["vault.atv.corrupt-", "vault.atv.corrupt-1x", "vault.atv.4.corrupt-1", "x.vault.atv.corrupt-1", "vault.atv.corrupt-1.tmp"] {
            assert!(!is_quarantined(n), "{n}");
        }
        // Список папки не получен — полноту проверить нельзя: ротация остановлена до
        // изменения ключей, следующее открытие её доводит.
        let (fs, ring, _) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![Rule { op: "list", name: "vault", code: 1117, times: 1, after: 0 }];
        assert!(matches!(v.rotate(), Err(VaultError::Io { code: Some(1117), .. })));
        assert_eq!(epochs(&ring), (vec![1, 2], 2));
        drop(v);
        assert!(reopen(&fs, &ring).unwrap().1.rotation_resumed);
        assert_eq!(epochs(&ring), (vec![2], 0));
    }

    // ---------- Ревью 57be83a, п. 1: обычное сохранение и доведение .tmp ----------

    fn gens_snapshot(fs: &MemFs) -> Vec<Option<Vec<u8>>> {
        GENS.iter().map(|g| fs.files.borrow().get(&dir().join(g)).cloned()).collect()
    }

    #[test]
    fn save_quarantines_damaged_generations_instead_of_overwriting() {
        let kinds: [(&str, &dyn Fn(&mut Vec<u8>)); 4] = [
            ("заголовок", &|b| b[0] ^= 0xFF),
            ("тег", &|b| *b.last_mut().unwrap() ^= 1),
            ("обрезан", &|b| b.truncate(30)),
            ("неизвестная эпоха", &|b| b[OFF_EPOCH] = 99),
        ];
        for g in GENS {
            for (kind, damage) in &kinds {
                let (fs, ring, _) = prepared();
                let mut b = bytes_of(&fs, g);
                damage(&mut b);
                put(&fs, g, b.clone());
                let (mut v, _) = reopen(&fs, &ring).unwrap();
                v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
                let expect = content(&v);
                let rep = v.save().unwrap();
                let q = format!("{g}.corrupt-1");
                assert_eq!(rep.quarantined, vec![q.clone()], "{g} {kind}");
                assert!(rep.backup_copied, "{g} {kind}");
                assert_eq!(bytes_of(&fs, &q), b, "{g} {kind}: отложенный файл не тот");
                let r = ring.saved.borrow().clone().unwrap();
                for gg in GENS {
                    if let Some(bytes) = fs.files.borrow().get(&dir().join(gg)) {
                        assert!(check_file(&r, bytes, true).is_ok(), "{g} {kind}: {gg} после сдвига не целый");
                    }
                }
                assert_eq!(content(&reopen(&fs, &ring).unwrap().0), expect);
            }
        }
        // Уже есть vault.atv.3.corrupt-3 (а 1 и 2 нет): новое имя — corrupt-4, старое не тронуто.
        let (fs, ring, _) = prepared();
        put(&fs, "vault.atv.3.corrupt-3", vec![7; 5]);
        fs.files.borrow_mut().get_mut(&dir().join(GENS[2])).unwrap()[0] ^= 0xFF;
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        assert_eq!(v.save().unwrap().quarantined, vec!["vault.atv.3.corrupt-4".to_string()]);
        assert_eq!(bytes_of(&fs, "vault.atv.3.corrupt-3"), vec![7; 5]);
    }

    #[test]
    fn save_does_not_shift_when_damage_cannot_be_handled() {
        // Перенос повреждённой .2 не удался — история не сдвигается вовсе, .1–.3 те же.
        let (fs, ring, _) = prepared();
        fs.files.borrow_mut().get_mut(&dir().join(GENS[1])).unwrap()[0] ^= 0xFF;
        let before = gens_snapshot(&fs);
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![Rule { op: "rename", name: "vault.atv.2", code: 5, times: usize::MAX, after: 0 }];
        v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
        let expect = content(&v);
        let rep = v.save().unwrap();
        assert!(!rep.backup_copied && rep.quarantined.is_empty() && !rep.notes.is_empty());
        assert_eq!(gens_snapshot(&fs), before);
        assert_eq!(content(&reopen(&fs, &ring).unwrap().0), expect, "новые данные сохранены");
        // Прошлая версия не прочиталась (ошибка устройства) — так же: ничего не сдвинуто.
        let (fs, ring, _) = prepared();
        let before = gens_snapshot(&fs);
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![Rule { op: "read", name: "vault.atv.3", code: 1117, times: 1, after: 0 }];
        let rep = v.save().unwrap();
        assert!(!rep.backup_copied && !rep.notes.is_empty());
        assert_eq!(gens_snapshot(&fs), before);
        // Список папки (нужен для уникального имени) не получен — перенос не делается.
        let (fs, ring, _) = prepared();
        fs.files.borrow_mut().get_mut(&dir().join(GENS[0])).unwrap()[0] ^= 0xFF;
        let before = gens_snapshot(&fs);
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![Rule { op: "list", name: "vault", code: 1117, times: 1, after: 0 }];
        let rep = v.save().unwrap();
        assert!(!rep.backup_copied);
        assert_eq!(gens_snapshot(&fs), before);
    }

    /// Состояние с проверенным `vault.atv.tmp` новее `vault.atv` (замена не удалась).
    fn with_pending_tmp() -> (MemFs, MemKeyring, Vec<(String, String, Vec<u8>)>) {
        let (fs, ring, _) = prepared();
        let gens = GENS.map(|g| bytes_of(&fs, g));
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![Rule { op: "rename", name: "vault.atv.tmp", code: 5, times: usize::MAX, after: 0 }];
        v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
        let expect = content(&v);
        assert!(v.save().is_err());
        assert!(names(&fs).contains(&MAIN_TMP.to_string()));
        // Состояние «сбой сразу после записи .tmp»: сдвиг истории ещё не начат.
        for (g, b) in GENS.iter().zip(gens) {
            put(&fs, g, b);
        }
        (fs, ring, expect)
    }

    #[test]
    fn tmp_promotion_follows_the_same_policy() {
        // Повреждённая .1/.2/.3 перед доведением .tmp — отложена, а не перезаписана.
        for g in GENS {
            let (fs, ring, expect) = with_pending_tmp();
            let mut b = bytes_of(&fs, g);
            *b.last_mut().unwrap() ^= 1;
            put(&fs, g, b.clone());
            let (v, rep) = reopen(&fs, &ring).unwrap();
            assert!(rep.promoted_tmp, "{g}");
            let q = format!("{g}.corrupt-1");
            assert!(rep.renamed_corrupt.contains(&q), "{g}: {:?}", rep.renamed_corrupt);
            assert_eq!(bytes_of(&fs, &q), b, "{g}");
            assert_eq!(content(&v), expect, "{g}");
        }
        // vault.atv повреждён и не переносится — .tmp не доводится поверх него: ошибка, диск не тронут.
        let (fs, ring, _) = with_pending_tmp();
        fs.files.borrow_mut().get_mut(&dir().join(MAIN)).unwrap()[70] ^= 1;
        let snap = fs.snapshot();
        let disk = MemFs {
            files: fs.files.clone(),
            rules: vec![Rule { op: "rename", name: "vault.atv", code: 5, times: usize::MAX, after: 0 }],
            ..Default::default()
        };
        let rs = MemKeyring { saved: ring.saved.clone(), stores: ring.stores.clone(), ..Default::default() };
        assert!(V::open_fast(disk, rs, dir(), rng()).is_err());
        assert_eq!(*fs.files.borrow(), *snap.borrow());
    }

    // ---------- Ревью шага 1: полная проверка записанного ----------

    #[test]
    fn written_files_get_full_check() {
        // Обычное сохранение: пароль не открывается / индекс нарушает предел — файл не принят.
        for (kind, problem) in [(Sabotage::Secret, FileProblem::Secrets), (Sabotage::HistoryLimit, FileProblem::Index)] {
            let (fs, ring, before) = prepared();
            let snap = fs.snapshot();
            let (mut v, _) = reopen(&fs, &ring).unwrap();
            v.sabotage = Some((MAIN, kind));
            assert_eq!(v.save().unwrap_err(), VaultError::Verify(problem), "{kind:?}");
            assert_eq!(*fs.files.borrow(), *snap.borrow(), "{kind:?}: диск не изменился");
            assert_eq!(content(&v), before);
        }
        // Ротация, текущий файл и каждое прошлое поколение: перезапечатанное с ошибкой не
        // заменяет исходное, .tmp убран, оба ключа на месте; без порчи ротация доводится.
        for target in [MAIN, GENS[0], GENS[1], GENS[2]] {
            for (kind, problem) in [(Sabotage::Secret, FileProblem::Secrets), (Sabotage::HistoryLimit, FileProblem::Index)] {
                let (fs, ring, before) = prepared();
                let original = bytes_of(&fs, target);
                let (mut v, _) = reopen(&fs, &ring).unwrap();
                v.sabotage = Some((target, kind));
                assert_eq!(v.rotate().unwrap_err(), VaultError::Verify(problem), "{target} {kind:?}");
                if target == MAIN {
                    assert_eq!(bytes_of(&fs, MAIN), original, "{kind:?}: vault.atv не заменён");
                } else {
                    // Поколение не заменено: всё ещё целое и на старой эпохе.
                    let r = ring.saved.borrow().clone().unwrap();
                    let (h, _) = check_file(&r, &bytes_of(&fs, target), true).unwrap();
                    assert_eq!(h.epoch, 1, "{target} {kind:?}: не заменено перезапечатанным с ошибкой");
                }
                assert!(!names(&fs).iter().any(|f| f.ends_with(".tmp")), "{target} {kind:?}");
                assert_eq!(epochs(&ring), (vec![1, 2], 2), "{target} {kind:?}");
                drop(v);
                let (v2, rep) = reopen(&fs, &ring).unwrap();
                assert!(rep.rotation_resumed, "{target} {kind:?}");
                assert_eq!(epochs(&ring), (vec![2], 0));
                assert_eq!(content(&v2), before);
            }
        }
    }

    #[test]
    fn check_file_covers_every_layer() {
        let (fs, ring, _) = prepared();
        let r = ring.saved.borrow().clone().unwrap();
        let good = bytes_of(&fs, MAIN);
        assert!(check_file(&r, &good, true).is_ok());
        let keys = VaultKeys::derive(r.key(1).unwrap(), &r.vault_id);
        let h = Header::parse(&good).unwrap();
        let seal = |json: &[u8]| format::encode_file(&h, &keys, json).unwrap();
        // Тег верен, но JSON, версия индекса или структура записи — нет.
        for json in [&b"not json"[..], br#"{"v":2,"entries":[]}"#, br#"{"v":1,"entries":[],"x":1}"#, br#"{"v":1,"entries":[{"id":"00"}]}"#] {
            assert_eq!(check_file(&r, &seal(json), false).unwrap_err(), FileProblem::Index);
        }
        // Пароль запечатан другим ключом записи: структура верна, глубокая проверка — нет.
        let (_, mut idx) = check_file(&r, &good, false).unwrap();
        idx.entries.swap(0, 1);
        let (a, b) = (idx.entries[0].id, idx.entries[1].id);
        idx.entries[0].id = b;
        idx.entries[1].id = a;
        let swapped = seal(&format::index_to_json(&idx));
        assert!(check_file(&r, &swapped, false).is_ok());
        assert_eq!(check_file(&r, &swapped, true).unwrap_err(), FileProblem::Secrets);
    }

    // ---------- Ревью 069e439 ----------

    /// Переписать поколение так, что заголовок, тег индекса и JSON верны, а у одной записи
    /// испорчен шифротекст пароля: `slot` 0 — текущий, 1.. — элемент истории.
    fn damage_secret_keep_file_valid(fs: &MemFs, ring: &MemKeyring, name: &str, slot: usize) -> Vec<u8> {
        let r = ring.saved.borrow().clone().unwrap();
        let bytes = bytes_of(fs, name);
        let (h, mut idx) = check_file(&r, &bytes, true).unwrap();
        let e = idx.entries.iter_mut().find(|e| e.history.len() >= slot).expect("запись с историей");
        let s = if slot == 0 { &mut e.secret } else { &mut e.history[slot - 1] };
        s.ct[0] ^= 1;
        let keys = VaultKeys::derive(r.key(h.epoch).unwrap(), &r.vault_id);
        let out = format::encode_file(&h, &keys, &format::index_to_json(&idx)).unwrap();
        assert!(check_file(&r, &out, false).is_ok(), "файл и индекс целы");
        assert_eq!(check_file(&r, &out, true).unwrap_err(), FileProblem::Secrets);
        put(fs, name, out.clone());
        out
    }

    #[test]
    fn shift_uses_deep_check() {
        for (case, slot) in [("шифротекст текущего пароля", 0usize), ("шифротекст элемента истории", 1)] {
            for g in GENS {
                let (fs, ring, _) = prepared();
                if slot == 1
                    && !check_file(&ring.saved.borrow().clone().unwrap(), &bytes_of(&fs, g), true).unwrap().1.entries.iter().any(|e| !e.history.is_empty())
                {
                    continue; // в этом поколении ещё нет истории
                }
                let damaged = damage_secret_keep_file_valid(&fs, &ring, g, slot);
                let (mut v, _) = reopen(&fs, &ring).unwrap();
                v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
                let expect = content(&v);
                let rep = v.save().unwrap();
                let q = format!("{g}.corrupt-1");
                println!("{case}, {g}: отложено {:?}", rep.quarantined);
                assert_eq!(rep.quarantined, vec![q.clone()], "{case} {g}");
                assert_eq!(bytes_of(&fs, &q), damaged, "{case} {g}: сохранён побайтно");
                let r = ring.saved.borrow().clone().unwrap();
                for gg in GENS {
                    if let Some(b) = fs.files.borrow().get(&dir().join(gg)) {
                        assert!(check_file(&r, b, true).is_ok(), "{case} {g}: {gg} не проходит глубокую проверку");
                    }
                }
                assert_eq!(content(&reopen(&fs, &ring).unwrap().0), expect);
            }
        }
    }

    #[test]
    fn promotion_waits_until_history_is_prepared() {
        type Fault = (&'static str, bool, Rule);
        let faults: [Fault; 3] = [
            ("ошибка чтения .2 перед сдвигом", false, Rule { op: "read", name: "vault.atv.2", code: 1117, times: 1, after: 0 }),
            ("ошибка списка папки при переносе", true, Rule { op: "list", name: "vault", code: 1117, times: usize::MAX, after: 0 }),
            ("ошибка переноса повреждённой .2", true, Rule { op: "rename", name: "vault.atv.2", code: 5, times: usize::MAX, after: 0 }),
        ];
        for (case, damage_g2, rule) in faults {
            let (fs, ring, expect) = with_pending_tmp();
            if damage_g2 {
                fs.files.borrow_mut().get_mut(&dir().join(GENS[1])).unwrap()[0] ^= 0xFF;
            }
            let snap = fs.snapshot();
            let disk = MemFs { files: fs.files.clone(), rules: vec![rule], ..Default::default() };
            let rs = MemKeyring { saved: ring.saved.clone(), stores: ring.stores.clone(), ..Default::default() };
            let (mut v, rep) = V::open_fast(disk, rs, dir(), rng()).unwrap();
            println!("{case}: promotion_pending={}, причина: {:?}", rep.promotion_pending, rep.notes);
            assert!(rep.promotion_pending && !rep.promoted_tmp, "{case}");
            assert_eq!(*fs.files.borrow(), *snap.borrow(), "{case}: vault.atv, .1–.3 и .tmp не тронуты");
            assert_eq!(content(&v), expect, "{case}: в памяти новейшие данные из .tmp");
            // Запись запрещена, пока .tmp не доведён: ни сохранение, ни ротация ничего не пишут.
            if damage_g2 {
                v.add_entry("https://e.example", "e", "", b"q", 5).unwrap();
                assert_eq!(v.save().unwrap_err(), VaultError::PromotionPending, "{case}");
                assert_eq!(v.rotate().unwrap_err(), VaultError::PromotionPending, "{case}");
                assert_eq!(*fs.files.borrow(), *snap.borrow(), "{case}: диск не тронут попытками записи");
            }
            drop(v);
            // Причина устранена — повторное открытие доводит .tmp, данные доступны.
            let (v2, rep2) = reopen(&fs, &ring).unwrap();
            assert!(rep2.promoted_tmp && !rep2.promotion_pending, "{case}");
            assert_eq!(content(&v2), expect, "{case}");
            assert!(!names(&fs).contains(&MAIN_TMP.to_string()), "{case}");
            if damage_g2 {
                assert_eq!(bytes_of(&fs, "vault.atv.2.corrupt-1"), snap.borrow()[&dir().join(GENS[1])], "{case}");
            }
            let r = ring.saved.borrow().clone().unwrap();
            for gg in GENS {
                if let Some(b) = fs.files.borrow().get(&dir().join(gg)) {
                    assert!(check_file(&r, b, true).is_ok(), "{case}: {gg}");
                }
            }
        }
        // Причина устранена без переоткрытия (ошибка была разовой): save() сам доводит .tmp
        // и затем сохраняет — новые данные не потеряны.
        let (fs, ring, _) = with_pending_tmp();
        let disk =
            MemFs { files: fs.files.clone(), rules: vec![Rule { op: "read", name: "vault.atv.2", code: 1117, times: 1, after: 0 }], ..Default::default() };
        let rs = MemKeyring { saved: ring.saved.clone(), stores: ring.stores.clone(), ..Default::default() };
        let (mut v, rep) = V::open_fast(disk, rs, dir(), rng()).unwrap();
        assert!(rep.promotion_pending);
        v.add_entry("https://e.example", "e", "", b"q", 5).unwrap();
        let expect = content(&v);
        v.save().unwrap();
        assert_eq!(content(&reopen(&fs, &ring).unwrap().0), expect);
    }

    #[test]
    fn partial_shift_retry_loses_nothing_more() {
        // .2 → .3 прошёл, .1 → .2 нет: доведение отложено. Повтор даёт ровно ту историю, что
        // и один успешный сдвиг: .1 = прежний vault.atv, .2 = прежняя .1, .3 = прежняя .2.
        let (fs, ring, expect) = with_pending_tmp();
        let (m0, g1, g2) = (bytes_of(&fs, MAIN), bytes_of(&fs, GENS[0]), bytes_of(&fs, GENS[1]));
        let disk = MemFs {
            files: fs.files.clone(),
            rules: vec![Rule { op: "rename", name: "vault.atv.1", code: 5, times: usize::MAX, after: 0 }],
            ..Default::default()
        };
        let rs = MemKeyring { saved: ring.saved.clone(), stores: ring.stores.clone(), ..Default::default() };
        let (_, rep) = V::open_fast(disk, rs, dir(), rng()).unwrap();
        assert!(rep.promotion_pending);
        assert_eq!(bytes_of(&fs, MAIN), m0, "vault.atv не перезаписан");
        assert_eq!(bytes_of(&fs, SHIFT_TMP), m0, "маркер незавершённого сдвига сохранён");
        let (v, rep) = reopen(&fs, &ring).unwrap();
        assert!(rep.promoted_tmp);
        assert_eq!((bytes_of(&fs, GENS[0]), bytes_of(&fs, GENS[1]), bytes_of(&fs, GENS[2])), (m0, g1, g2));
        assert_eq!(content(&v), expect);
    }

    // ---------- Ревью f0783f5: возобновляемый сдвиг истории ----------

    /// M — vault.atv, A, B, C — .1–.3 до сдвига.
    fn mabc(fs: &MemFs) -> [Vec<u8>; 4] {
        let r = [MAIN, GENS[0], GENS[1], GENS[2]].map(|n| bytes_of(fs, n));
        for i in 0..4 {
            for j in 0..i {
                assert_ne!(r[i], r[j], "исходные файлы различны");
            }
        }
        r
    }

    /// .1–.3 побайтно равны ожидаемым и проходят глубокую проверку; .tmp не осталось.
    fn assert_history(case: &str, fs: &MemFs, ring: &MemKeyring, want: [&Vec<u8>; 3]) {
        let r = ring.saved.borrow().clone().unwrap();
        for (g, w) in GENS.iter().zip(want) {
            let b = bytes_of(fs, g);
            assert!(b == *w, "{case}: {g} не то поколение");
            assert!(check_file(&r, &b, true).is_ok(), "{case}: {g} не проходит глубокую проверку");
        }
        assert!(check_file(&r, &bytes_of(fs, MAIN), true).is_ok(), "{case}: vault.atv");
        assert!(!names(fs).iter().any(|n| n.ends_with(".tmp")), "{case}: остался .tmp {:?}", names(fs));
    }

    fn open_with(fs: &MemFs, ring: &MemKeyring, rules: Vec<Rule>) -> Result<(V, OpenReport), VaultError> {
        let disk = MemFs { files: fs.files.clone(), rules, ..Default::default() };
        V::open_fast(disk, MemKeyring { saved: ring.saved.clone(), stores: ring.stores.clone(), ..Default::default() }, dir(), rng())
    }

    fn last_step_fails() -> Rule {
        Rule { op: "rename", name: SHIFT_TMP, code: 5, times: usize::MAX, after: 0 }
    }

    /// save() с отказом на последнем шаге: состояние –, A, B с маркером M.
    fn failed_last_step() -> (MemFs, MemKeyring, V, [Vec<u8>; 4], Vec<(String, String, Vec<u8>)>) {
        let (fs, ring, _) = prepared();
        let old = mabc(&fs);
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![last_step_fails()];
        v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
        let expect = content(&v);
        assert!(matches!(v.save(), Err(VaultError::HistoryPending(_))));
        assert_eq!(bytes_of(&fs, MAIN), old[0], "vault.atv не перезаписан");
        assert_eq!(bytes_of(&fs, SHIFT_TMP), old[0], "маркер — копия vault.atv");
        assert!(!names(&fs).contains(&GENS[0].to_string()));
        assert_eq!((bytes_of(&fs, GENS[1]), bytes_of(&fs, GENS[2])), (old[1].clone(), old[2].clone()));
        assert!(names(&fs).contains(&MAIN_TMP.to_string()), "проверенный .tmp сохранён");
        (fs, ring, v, old, expect)
    }

    #[test]
    fn shift_1_last_step_refused_then_reopened() {
        // Отказ при доведении .tmp во время открытия; отказ повторяется несколько раз.
        let (fs, ring, expect) = with_pending_tmp();
        let old = mabc(&fs);
        for n in 0..4 {
            let (_, rep) = open_with(&fs, &ring, vec![last_step_fails()]).unwrap();
            assert!(rep.promotion_pending, "попытка {n}");
            assert_eq!(bytes_of(&fs, MAIN), old[0]);
            assert_eq!((bytes_of(&fs, GENS[1]), bytes_of(&fs, GENS[2])), (old[1].clone(), old[2].clone()), "попытка {n}");
        }
        let (v, rep) = reopen(&fs, &ring).unwrap();
        assert!(rep.promoted_tmp && !rep.history_pending);
        assert_history("отказ до выполнения", &fs, &ring, [&old[0], &old[1], &old[2]]);
        assert_eq!(content(&v), expect);
    }

    #[test]
    fn shift_2_step_done_but_reported_as_error() {
        // Каждое из трёх переименований выполнено, но вернуло ошибку (и временную, и нет).
        for name in [SHIFT_TMP, GENS[0], GENS[1]] {
            for code in [5, 1117] {
                let (fs, ring, expect) = with_pending_tmp();
                let old = mabc(&fs);
                let (_, rep) = open_with(&fs, &ring, vec![Rule { op: "rename-after", name, code, times: 1, after: 0 }]).unwrap();
                assert!(rep.promoted_tmp, "{name}: выполненный шаг распознан сразу");
                assert_history(name, &fs, &ring, [&old[0], &old[1], &old[2]]);
                assert_eq!(content(&reopen(&fs, &ring).unwrap().0), expect);
                assert_history(name, &fs, &ring, [&old[0], &old[1], &old[2]]);
            }
        }
        // Последний шаг выполнен, вернул ошибку, и проверить это тоже не удалось:
        // доведение отложено, а повторное открытие видит .1 = vault.atv и не сдвигает снова.
        let (fs, ring, expect) = with_pending_tmp();
        let old = mabc(&fs);
        let rules = vec![
            Rule { op: "rename-after", name: SHIFT_TMP, code: 1117, times: 1, after: 0 },
            Rule { op: "read", name: "vault.atv.1", code: 1117, times: 1, after: 1 },
        ];
        let (_, rep) = open_with(&fs, &ring, rules).unwrap();
        assert!(rep.promotion_pending);
        assert_eq!(bytes_of(&fs, GENS[0]), old[0], "шаг на диске выполнен");
        let (v, rep) = reopen(&fs, &ring).unwrap();
        assert!(rep.promoted_tmp);
        assert_history("выполнен, но ошибка", &fs, &ring, [&old[0], &old[1], &old[2]]);
        assert_eq!(content(&v), expect);
    }

    #[test]
    fn shift_3_last_step_refused_then_save_again() {
        let (fs, ring, mut v, old, expect) = failed_last_step();
        assert!(matches!(v.save(), Err(VaultError::HistoryPending(_))), "отказ сохраняется — и повтор ничего не теряет");
        assert_eq!((bytes_of(&fs, GENS[1]), bytes_of(&fs, GENS[2])), (old[1].clone(), old[2].clone()));
        v.fs.rules.clear();
        let g = v.generation();
        let rep = v.save().unwrap();
        assert!(rep.backup_copied);
        assert_eq!(v.generation(), g + 1, "одно новое поколение, как при одном успешном сохранении");
        assert_history("повтор save()", &fs, &ring, [&old[0], &old[1], &old[2]]);
        let (v2, rep) = reopen(&fs, &ring).unwrap();
        assert_eq!((content(&v2), rep.generation, rep.rollback_warning), (expect, g + 1, false));
    }

    #[test]
    fn shift_4_last_step_refused_then_process_restarts() {
        let (fs, ring, v, old, expect) = failed_last_step();
        drop(v);
        let (v2, rep) = reopen(&fs, &ring).unwrap();
        assert!(rep.promoted_tmp && !rep.promotion_pending && !rep.history_pending);
        assert_history("перезапуск", &fs, &ring, [&old[0], &old[1], &old[2]]);
        assert_eq!(content(&v2), expect);
        // То же, но vault.atv.tmp не сохранился: сдвиг завершается, следующее сохранение
        // видит .1 = vault.atv и не сдвигает второй раз.
        let (fs, ring, v, old, _) = failed_last_step();
        drop(v);
        fs.files.borrow_mut().remove(&dir().join(MAIN_TMP));
        let (mut v2, rep) = reopen(&fs, &ring).unwrap();
        assert!(!rep.promoted_tmp && !rep.history_pending);
        assert_history("перезапуск без .tmp", &fs, &ring, [&old[0], &old[1], &old[2]]);
        v2.save().unwrap();
        assert_history("и сохранение", &fs, &ring, [&old[0], &old[1], &old[2]]);
    }

    #[test]
    fn shift_5_damaged_or_substituted_marker_is_not_accepted() {
        let (_, _, _, other, _) = failed_last_step(); // файл другого хранилища
        type Make = Box<dyn Fn(&[Vec<u8>; 4]) -> Vec<u8>>;
        let kinds: Vec<(&str, Make)> = vec![
            (
                "испорчен байт",
                Box::new(|o| {
                    let mut b = o[0].clone();
                    b[70] ^= 1;
                    b
                }),
            ),
            (
                "испорчен тег",
                Box::new(|o| {
                    let mut b = o[0].clone();
                    *b.last_mut().unwrap() ^= 1;
                    b
                }),
            ),
            (
                "лишние байты",
                Box::new(|o| {
                    let mut b = o[0].clone();
                    b.push(7);
                    b
                }),
            ),
            ("подменён прежним .3", Box::new(|o| o[3].clone())),
            ("подменён файлом другого хранилища", Box::new(move |_| other[0].clone())),
        ];
        for (kind, make) in &kinds {
            // а) сдвиг остановлен на последнем шаге; б) сдвиг ещё не начат.
            for started in [true, false] {
                let case = format!("{kind}, сдвиг начат: {started}");
                let (fs, ring, old) = if started {
                    let (fs, ring, _, old, _) = failed_last_step();
                    (fs, ring, old)
                } else {
                    let (fs, ring, _) = with_pending_tmp();
                    let old = mabc(&fs);
                    (fs, ring, old)
                };
                put(&fs, SHIFT_TMP, make(&old));
                let snap = fs.snapshot();
                let (mut v, rep) = reopen(&fs, &ring).unwrap();
                println!("{case}: {:?}", rep.notes);
                assert!(rep.promotion_pending && !rep.promoted_tmp, "{case}");
                assert_eq!(v.save().unwrap_err(), VaultError::PromotionPending, "{case}");
                assert!(*fs.files.borrow() == *snap.borrow(), "{case}: диск изменён");
                drop(v);
                // Без vault.atv.tmp — то же: данные читаются, запись отказывает, .1–.3 целы.
                fs.files.borrow_mut().remove(&dir().join(MAIN_TMP));
                let snap = fs.snapshot();
                let (mut v, rep) = reopen(&fs, &ring).unwrap();
                assert!(rep.history_pending && !rep.notes.is_empty(), "{case}");
                assert!(*fs.files.borrow() == *snap.borrow(), "{case}: диск изменён открытием");
                assert!(matches!(v.save(), Err(VaultError::HistoryPending(_))), "{case}");
                for n in [MAIN, SHIFT_TMP, GENS[0], GENS[1], GENS[2]] {
                    let p = dir().join(n);
                    assert!(fs.files.borrow().get(&p) == snap.borrow().get(&p), "{case}: {n} изменён");
                }
                // Владелец убрал непонятный файл — сдвиг завершается без потерь.
                drop(v);
                fs.files.borrow_mut().remove(&dir().join(SHIFT_TMP));
                reopen(&fs, &ring).unwrap();
                assert_history(&case, &fs, &ring, [&old[0], &old[1], &old[2]]);
            }
        }
        // Обрывок копирования (начало vault.atv, хвост пуст или из нулей) своих данных не
        // содержит: не принимается за готовую копию, копия делается заново.
        for zeros in [false, true] {
            let (fs, ring, _, old, expect) = failed_last_step();
            let mut b = old[0][..old[0].len() / 2].to_vec();
            if zeros {
                b.resize(old[0].len(), 0);
            }
            put(&fs, SHIFT_TMP, b);
            let (v, rep) = reopen(&fs, &ring).unwrap();
            assert!(rep.promoted_tmp);
            assert_history("обрывок", &fs, &ring, [&old[0], &old[1], &old[2]]);
            assert_eq!(content(&v), expect);
        }
    }

    #[test]
    fn shift_6_history_survives_any_two_crashes() {
        // Сбой на каждой операции save(), затем сбой на каждой операции восстановления,
        // затем чистое открытие. История — побайтно до сдвига или после одного сдвига.
        let (mut total, mut max_first) = (0, 0);
        for m1 in [Crash::Before, Crash::After, Crash::TornBoth] {
            for m2 in [Crash::Before, Crash::After, Crash::TornBoth] {
                for n1 in 0.. {
                    let (fs, ring, _) = prepared();
                    let old = mabc(&fs);
                    let (mut v, _) = reopen(&fs, &ring).unwrap();
                    v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
                    v.fs.crash_at = Some((v.fs.ops + n1, m1));
                    let _ = v.save();
                    if !v.fs.crashed {
                        max_first = max_first.max(n1);
                        break;
                    }
                    drop(v);
                    let after_first = fs.snapshot();
                    for n2 in 0.. {
                        let disk = MemFs { files: Rc::new(RefCell::new(after_first.borrow().clone())), ..Default::default() };
                        let second = MemFs { files: disk.files.clone(), crash_at: Some((n2, m2)), ..Default::default() };
                        let rs = MemKeyring { saved: ring.saved.clone(), stores: ring.stores.clone(), ..Default::default() };
                        let clean = V::open_fast(second, rs, dir(), rng()).is_ok_and(|(v, _)| !v.fs.crashed);
                        let case = format!("{m1:?} {n1} / {m2:?} {n2}");
                        let (_, rep) = reopen(&disk, &ring).unwrap_or_else(|e| panic!("{case}: {e}"));
                        assert!(!rep.promotion_pending && !rep.history_pending, "{case}: {:?}", rep.notes);
                        if bytes_of(&disk, MAIN) == old[0] && bytes_of(&disk, GENS[0]) == old[1] {
                            assert_history(&case, &disk, &ring, [&old[1], &old[2], &old[3]]);
                        } else {
                            assert_history(&case, &disk, &ring, [&old[0], &old[1], &old[2]]);
                        }
                        total += 1;
                        if clean {
                            break;
                        }
                    }
                }
            }
        }
        println!("двойные сбои: {total} сочетаний, точек первого сбоя {max_first}");
        assert!(total > 500);
    }

    #[test]
    fn shift_marker_is_used_when_main_is_damaged() {
        // Сдвиг остановлен на последнем шаге, .tmp нет, vault.atv повредился. Самая новая
        // целая копия — маркер: восстановление берёт её, а не более старую .2.
        let (fs, ring, v, old, _) = failed_last_step();
        drop(v);
        fs.files.borrow_mut().remove(&dir().join(MAIN_TMP));
        fs.files.borrow_mut().get_mut(&dir().join(MAIN)).unwrap()[70] ^= 1;
        let (_, rep) = reopen(&fs, &ring).unwrap();
        assert_eq!(rep.recovered_from, Some(SHIFT_TMP));
        assert_eq!(bytes_of(&fs, MAIN), old[0]);
        assert_history("vault.atv повреждён", &fs, &ring, [&old[0], &old[1], &old[2]]);
        // То же, но .tmp есть: он доведён, маркер занимает своё место в .1 при записи.
        let (fs, ring, v, old, expect) = failed_last_step();
        drop(v);
        fs.files.borrow_mut().get_mut(&dir().join(MAIN)).unwrap()[70] ^= 1;
        let (mut v2, rep) = reopen(&fs, &ring).unwrap();
        assert!(rep.promoted_tmp && !rep.history_pending, "{:?}", rep.notes);
        assert_eq!(content(&v2), expect);
        let n = bytes_of(&fs, MAIN);
        v2.save().unwrap();
        assert_history("vault.atv повреждён, .tmp есть", &fs, &ring, [&n, &old[0], &old[1]]);
    }

    #[test]
    fn unknown_marker_keeps_all_keys_in_rotation() {
        // Текущий файл уже на новой эпохе, осталось удалить старый ключ, но появился
        // непонятный .1.tmp: его эпоха неизвестна, ключи остаются.
        let (fs, ring, _) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.ring_store.fail_store_at = Some(*ring.stores.borrow() + 1);
        assert!(v.rotate().is_err());
        drop(v);
        put(&fs, SHIFT_TMP, vec![9; 200]);
        reopen(&fs, &ring).unwrap();
        assert_eq!(epochs(&ring).0, vec![1, 2]);
        assert_eq!(bytes_of(&fs, SHIFT_TMP), vec![9; 200]);
    }

    // ---------- Коммит 0.3: vault.atv.tmp не теряется при ошибке чтения и без ключа ----------

    fn read_error(code: i32) -> Rule {
        Rule { op: "read", name: MAIN_TMP, code, times: usize::MAX, after: 0 }
    }

    /// Причина устранена: .tmp доведён, история сдвинута ровно один раз, данные новые.
    fn assert_recovered(case: &str, fs: &MemFs, ring: &MemKeyring, tmp: &[u8], old: &[Vec<u8>; 4], expect: &[(String, String, Vec<u8>)]) {
        let (v, rep) = reopen(fs, ring).unwrap_or_else(|e| panic!("{case}: {e}"));
        assert!(rep.promoted_tmp && !rep.promotion_pending && !rep.history_pending, "{case}: {rep:?}");
        assert!(bytes_of(fs, MAIN) == tmp, "{case}: vault.atv — это прежний .tmp");
        assert_eq!(content(&v), expect, "{case}");
        assert_history(case, fs, ring, [&old[0], &old[1], &old[2]]);
    }

    #[test]
    fn tmp_read_error_keeps_every_file() {
        // 5 — доступ запрещён, 32/33 — занят, 23 — ошибка CRC, 1117 — ошибка устройства.
        for code in [5, 32, 33, 23, 1117] {
            // exists() отвечает верно либо, как Path::exists при ошибке доступа, «файла нет».
            for hidden in [false, true] {
                let case = format!("код {code}, exists скрывает файл: {hidden}");
                let (fs, ring, expect) = with_pending_tmp();
                let (old, tmp, snap) = (mabc(&fs), bytes_of(&fs, MAIN_TMP), fs.snapshot());
                let mut rules = vec![read_error(code)];
                if hidden {
                    rules.push(Rule { op: "exists", name: MAIN_TMP, code: 0, times: 0, after: 0 });
                }
                for _ in 0..2 {
                    let err = open_with(&fs, &ring, rules.clone()).unwrap_err();
                    assert!(matches!(err, VaultError::Io { code: Some(c), .. } if c == code), "{case}: {err}");
                    assert!(*fs.files.borrow() == *snap.borrow(), "{case}: диск изменён");
                }
                assert_recovered(&case, &fs, &ring, &tmp, &old, &expect);
            }
        }
        // Временная ошибка (файл занят два раза) проходит за счёт повторов.
        let (fs, ring, expect) = with_pending_tmp();
        let (v, rep) = open_with(&fs, &ring, vec![Rule { times: 2, ..read_error(32) }]).unwrap();
        assert!(rep.promoted_tmp);
        assert_eq!(content(&v), expect);
    }

    #[test]
    fn tmp_read_error_stops_before_damaged_main_is_moved() {
        for code in [5, 1117] {
            // vault.atv повреждён либо отсутствует; .tmp не читается.
            for missing in [false, true] {
                let case = format!("код {code}, vault.atv отсутствует: {missing}");
                let (fs, ring, expect) = with_pending_tmp();
                let tmp = bytes_of(&fs, MAIN_TMP);
                if missing {
                    fs.files.borrow_mut().remove(&dir().join(MAIN));
                } else {
                    fs.files.borrow_mut().get_mut(&dir().join(MAIN)).unwrap()[70] ^= 1;
                }
                let snap = fs.snapshot();
                let err = open_with(&fs, &ring, vec![read_error(code)]).unwrap_err();
                assert!(matches!(err, VaultError::Io { code: Some(c), .. } if c == code), "{case}: {err}");
                assert!(*fs.files.borrow() == *snap.borrow(), "{case}: диск изменён");
                // Причина устранена: восстановление завершается, повреждённый файл отложен.
                let (v, rep) = reopen(&fs, &ring).unwrap();
                assert!(rep.promoted_tmp, "{case}");
                assert_eq!(content(&v), expect, "{case}");
                assert!(bytes_of(&fs, MAIN) == tmp, "{case}");
                if !missing {
                    assert!(bytes_of(&fs, "vault.atv.corrupt-1") == snap.borrow()[&dir().join(MAIN)], "{case}");
                }
                for g in GENS {
                    assert!(bytes_of(&fs, g) == snap.borrow()[&dir().join(g)], "{case}: {g} не сдвигалась");
                }
            }
        }
    }

    #[test]
    fn tmp_without_key_is_kept_until_key_returns() {
        for main_damaged in [false, true] {
            let (fs, ring, expect) = with_pending_tmp();
            let ring1 = ring.saved.borrow().clone().unwrap();
            // Настоящий .tmp на эпохе 2, ключа которой в наборе нет.
            let root2 = RootKey::from_bytes([42; 32]);
            let (k1, k2) = (VaultKeys::derive(ring1.key(1).unwrap(), &ring1.vault_id), VaultKeys::derive(&root2, &ring1.vault_id));
            let (h, idx) = check_file(&ring1, &bytes_of(&fs, MAIN_TMP), true).unwrap();
            let idx = reseal_index(&idx, &k1, &k2, &ring1.vault_id, &mut *rng()).unwrap();
            let tmp = encode(&mut *rng(), &mut Vec::new(), ring1.vault_id, &idx, 2, &k2, h.generation).unwrap();
            put(&fs, MAIN_TMP, tmp.clone());
            let old = mabc(&fs);
            if main_damaged {
                fs.files.borrow_mut().get_mut(&dir().join(MAIN)).unwrap()[70] ^= 1;
            }
            let snap = fs.snapshot();
            for _ in 0..2 {
                assert_eq!(reopen(&fs, &ring).unwrap_err(), VaultError::KeyMissing(2));
                assert!(*fs.files.borrow() == *snap.borrow(), "диск изменён");
            }
            // Ключ вернулся — восстановление завершается.
            ring.saved.borrow_mut().as_mut().unwrap().keys.push((2, root2));
            if main_damaged {
                let (v, rep) = reopen(&fs, &ring).unwrap();
                assert!(rep.promoted_tmp && bytes_of(&fs, MAIN) == tmp);
                assert_eq!(content(&v), expect);
            } else {
                assert_recovered("ключ вернулся", &fs, &ring, &tmp, &old, &expect);
            }
        }
    }

    #[test]
    fn damaged_tmp_follows_existing_policy() {
        let kinds: [(&str, &dyn Fn(&mut Vec<u8>)); 4] =
            [("метка", &|b| b[0] ^= 0xFF), ("тег", &|b| *b.last_mut().unwrap() ^= 1), ("обрезан", &|b| b.truncate(40)), ("пустой", &|b| b.clear())];
        for (kind, damage) in kinds {
            let (fs, ring, _) = with_pending_tmp();
            fs.files.borrow_mut().remove(&dir().join(MAIN_TMP));
            let before = content(&reopen(&fs, &ring).unwrap().0);
            let (fs, ring, _) = with_pending_tmp();
            let snap = fs.snapshot();
            let mut b = bytes_of(&fs, MAIN_TMP);
            damage(&mut b);
            put(&fs, MAIN_TMP, b);
            let (v, rep) = reopen(&fs, &ring).unwrap();
            assert!(!rep.promoted_tmp, "{kind}");
            assert_eq!(content(&v), before, "{kind}: открыт прежний vault.atv");
            assert!(!names(&fs).contains(&MAIN_TMP.to_string()), "{kind}: повреждённый .tmp убран");
            for n in [MAIN, GENS[0], GENS[1], GENS[2]] {
                assert!(bytes_of(&fs, n) == snap.borrow()[&dir().join(n)], "{kind}: {n} изменён");
            }
        }
    }

    #[test]
    fn unreadable_file_is_not_reported_as_missing() {
        // exists() говорит «нет», чтение — «доступ запрещён»: ни один файл хранилища не
        // считается отсутствующим, пустое хранилище не создаётся, диск не меняется.
        for name in [MAIN, MAIN_TMP] {
            let (fs, ring, _) = with_pending_tmp();
            let snap = fs.snapshot();
            let rules = vec![Rule { op: "read", name, code: 5, times: usize::MAX, after: 0 }, Rule { op: "exists", name, code: 0, times: 0, after: 0 }];
            assert!(matches!(open_with(&fs, &ring, rules).unwrap_err(), VaultError::Io { code: Some(5), .. }), "{name}");
            assert!(*fs.files.borrow() == *snap.borrow(), "{name}: диск изменён");
        }
        // Файла действительно нет — это по-прежнему «нет», а не ошибка.
        let (fs, ring, before) = prepared();
        let snap = fs.snapshot();
        let (v, rep) = reopen(&fs, &ring).unwrap();
        assert!(!rep.promoted_tmp);
        assert_eq!(content(&v), before);
        assert!(*fs.files.borrow() == *snap.borrow());
    }

    #[test]
    fn real_file_system_read_error_is_not_missing() {
        // Настоящая ФС, StdFs. Вместо .tmp — папка с этим именем: на Windows чтение даёт
        // «доступ запрещён» (5), на Linux — EISDIR. Отдельная временная папка теста.
        let d = std::env::temp_dir().join(format!("atom-vault-tmp-read-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let ring = MemKeyring::default();
        let mut v = Vault::create(StdFs, ring.clone(), d.clone(), rng()).unwrap();
        v.add_entry("https://a.example", "a", "", b"p", 1).unwrap();
        v.save().unwrap();
        drop(v);
        let main = std::fs::read(d.join(MAIN)).unwrap();
        std::fs::create_dir(d.join(MAIN_TMP)).unwrap();
        let err = Vault::open(StdFs, ring.clone(), d.clone(), rng()).map(|_| ()).unwrap_err();
        println!("настоящая ФС: {err}");
        assert!(matches!(err, VaultError::Io { .. }), "{err}");
        #[cfg(windows)]
        assert!(matches!(err, VaultError::Io { code: Some(5), .. }), "{err}");
        assert!(d.join(MAIN_TMP).is_dir());
        assert_eq!(std::fs::read(d.join(MAIN)).unwrap(), main);
        std::fs::remove_dir(d.join(MAIN_TMP)).unwrap();
        let (v, _) = Vault::open(StdFs, ring, d.clone(), rng()).unwrap();
        assert_eq!(v.len(), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }

    // ---------- Н1: пустое хранилище не создаётся рядом со следами прежнего ----------

    /// Папка без единого файла хранилища, набор ключей с одной эпохой.
    fn keys_without_files() -> (MemFs, MemKeyring) {
        let (_, ring, _) = prepared();
        (MemFs::new(), ring)
    }

    #[test]
    fn total_damage_never_turns_into_empty_vault() {
        let (fs, ring, before) = prepared();
        let originals = mabc(&fs);
        for n in [MAIN, GENS[0], GENS[1], GENS[2]] {
            fs.files.borrow_mut().get_mut(&dir().join(n)).unwrap()[70] ^= 1;
        }
        let damaged = [MAIN, GENS[0], GENS[1], GENS[2]].map(|n| bytes_of(&fs, n));
        assert_eq!(reopen(&fs, &ring).unwrap_err(), VaultError::NoReadableVault);
        let snap = fs.snapshot();
        for n in 2..5 {
            assert_eq!(reopen(&fs, &ring).unwrap_err(), VaultError::NoReadableVault, "открытие {n}");
            assert!(*fs.files.borrow() == *snap.borrow(), "открытие {n}: диск изменён");
        }
        for (n, b) in [MAIN, GENS[0], GENS[1], GENS[2]].iter().zip(&damaged) {
            assert!(bytes_of(&fs, &format!("{n}.corrupt-1")) == *b, "{n}: отложенный файл не тот");
        }
        // То же без vault.gen: достаточно самих отложенных файлов.
        fs.files.borrow_mut().remove(&dir().join(GEN_HINT));
        assert_eq!(reopen(&fs, &ring).unwrap_err(), VaultError::NoReadableVault);
        // Владелец вернул целую версию — данные открываются.
        put(&fs, MAIN, originals[0].clone());
        assert_eq!(content(&reopen(&fs, &ring).unwrap().0), before);
    }

    #[test]
    fn any_trace_of_old_vault_blocks_empty_initialization() {
        let traces = ["vault.atv.corrupt-1", "vault.atv.corrupt-7", "vault.atv.1.corrupt-1", "vault.atv.2.corrupt-3", "vault.atv.3.corrupt-12", GEN_HINT];
        for name in traces {
            for data in [vec![], vec![1, 2, 3]] {
                let (fs, ring) = keys_without_files();
                put(&fs, name, data);
                let snap = fs.snapshot();
                assert_eq!(reopen(&fs, &ring).unwrap_err(), VaultError::NoReadableVault, "{name}");
                assert!(*fs.files.borrow() == *snap.borrow(), "{name}: диск изменён");
                // exists() скрывает файл — решение всё равно по списку папки.
                let hidden = vec![Rule { op: "exists", name, code: 0, times: 0, after: 0 }];
                assert_eq!(open_with(&fs, &ring, hidden).unwrap_err(), VaultError::NoReadableVault, "{name}");
                assert!(*fs.files.borrow() == *snap.borrow(), "{name}: диск изменён");
            }
        }
    }

    #[test]
    fn listing_error_blocks_empty_initialization() {
        for code in [5, 1117] {
            let (fs, ring) = keys_without_files();
            let err = open_with(&fs, &ring, vec![Rule { op: "list", name: "", code, times: usize::MAX, after: 0 }]).unwrap_err();
            assert!(matches!(err, VaultError::Io { code: Some(c), .. } if c == code), "{err}");
            assert!(fs.files.borrow().is_empty(), "ничего не создано");
            // Список снова доступен — следов нет, пустое хранилище создаётся.
            assert!(reopen(&fs, &ring).unwrap().1.initialized_empty);
        }
    }

    #[test]
    fn truly_new_vault_is_still_initialized() {
        let (fs, ring) = keys_without_files();
        // Посторонние файлы следами хранилища не считаются.
        for n in [".lock", "vault.key", "notes.txt"] {
            put(&fs, n, vec![1]);
        }
        let (mut v, rep) = reopen(&fs, &ring).unwrap();
        assert!(rep.initialized_empty && v.is_empty());
        v.add_entry("https://a.example", "a", "", b"p", 1).unwrap();
        v.save().unwrap();
        drop(v);
        let (v, rep) = reopen(&fs, &ring).unwrap();
        assert!(!rep.initialized_empty);
        assert_eq!(v.len(), 1);
    }

    // ---------- Н2: после неопределённой ошибки KeyringStore экземпляр ничего не меняет ----------

    fn is_unsettled<T: std::fmt::Debug>(r: Result<T, VaultError>) -> bool {
        matches!(r, Err(VaultError::KeyringUnsettled { .. }))
    }

    fn saved_keys(ring: &MemKeyring) -> Vec<(u32, [u8; 32])> {
        ring.saved.borrow().as_ref().unwrap().keys.iter().map(|(e, k)| (*e, *k.expose())).collect()
    }

    /// Все изменяющие операции отказывают, чтение работает, ни диск, ни набор ключей не тронуты.
    fn assert_frozen(case: &str, v: &mut V, fs: &MemFs, ring: &MemKeyring, before: &[(String, String, Vec<u8>)]) {
        let (snap, keys, calls, ops) = (fs.snapshot(), saved_keys(ring), v.ring_store.calls, v.fs.ops);
        let id = v.entries()[0].id;
        for _ in 0..2 {
            assert!(is_unsettled(v.save()), "{case}: save");
            assert!(is_unsettled(v.rotate()), "{case}: rotate");
            assert!(is_unsettled(v.add_entry("https://n.example", "n", "", b"p", 9)), "{case}: add_entry");
            assert!(is_unsettled(v.set_password(id, b"new", 9)), "{case}: set_password");
            assert!(is_unsettled(v.update_entry(id, "https://n.example", "n", "", 9)), "{case}: update_entry");
            assert!(is_unsettled(v.remove_entry(id)), "{case}: remove_entry");
        }
        assert_eq!(v.ring_store.calls, calls, "{case}: к KeyringStore больше не обращаются");
        assert_eq!(v.fs.ops, ops, "{case}: ни одной операции с диском");
        assert!(*fs.files.borrow() == *snap.borrow(), "{case}: диск изменён");
        assert!(saved_keys(ring) == keys, "{case}: набор ключей изменён");
        assert_eq!(content(v), before, "{case}: чтение работает, данные прежние");
    }

    #[test]
    fn unsettled_store_at_rotation_start_freezes_vault() {
        // stored: новый набор уже сохранён, хотя store() вернул ошибку; иначе действует прежний.
        for stored in [true, false] {
            let case = format!("начало ротации, набор сохранён: {stored}");
            let (fs, ring, before) = prepared();
            let snap = fs.snapshot();
            let (mut v, _) = reopen(&fs, &ring).unwrap();
            let n = Some(*ring.stores.borrow());
            if stored {
                v.ring_store.crash_after_store_at = n;
            } else {
                v.ring_store.unsettled_store_at = n;
            }
            assert!(is_unsettled(v.rotate()), "{case}");
            assert!(*fs.files.borrow() == *snap.borrow(), "{case}: следующие шаги ротации не выполнялись");
            assert_eq!(epochs(&ring), if stored { (vec![1, 2], 2) } else { (vec![1], 0) }, "{case}");
            let keys = saved_keys(&ring);
            assert_frozen(&case, &mut v, &fs, &ring, &before);
            drop(v);
            // Новое открытие узнаёт набор через load().
            let (mut v, rep) = reopen(&fs, &ring).unwrap();
            assert_eq!(rep.rotation_resumed, stored, "{case}");
            assert_eq!(content(&v), before, "{case}");
            if stored {
                // Ротация доведена тем самым ключом эпохи 2, второго ключа не появилось.
                assert_eq!(v.epoch(), 2, "{case}");
                assert!(saved_keys(&ring) == keys[1..], "{case}: ключ эпохи 2 тот же");
            } else {
                assert_eq!(v.epoch(), 1, "{case}");
                v.rotate().unwrap();
                assert_eq!(epochs(&ring), (vec![2], 0), "{case}");
            }
            v.save().unwrap();
        }
    }

    #[test]
    fn unsettled_store_at_rotation_end_freezes_vault() {
        for stored in [true, false] {
            let case = format!("конец ротации, набор сохранён: {stored}");
            let (fs, ring, before) = prepared();
            let (mut v, _) = reopen(&fs, &ring).unwrap();
            let n = Some(*ring.stores.borrow() + 1);
            if stored {
                v.ring_store.crash_after_store_at = n;
            } else {
                v.ring_store.unsettled_store_at = n;
            }
            assert!(is_unsettled(v.rotate()), "{case}");
            assert_eq!(epochs(&ring), if stored { (vec![2], 0) } else { (vec![1, 2], 2) }, "{case}");
            assert_frozen(&case, &mut v, &fs, &ring, &before);
            drop(v);
            let (mut v, rep) = reopen(&fs, &ring).unwrap();
            assert_eq!(rep.rotation_resumed, !stored, "{case}");
            assert_eq!((v.epoch(), epochs(&ring)), (2, (vec![2], 0)), "{case}");
            assert_eq!(content(&v), before, "{case}");
            v.save().unwrap();
        }
    }

    #[test]
    fn open_does_not_hide_unsettled_keyring() {
        for stored in [true, false] {
            // Ротация начата и прервана; при доведении внутри open() store() не определён.
            let (fs, ring, before) = prepared();
            let (mut v, _) = reopen(&fs, &ring).unwrap();
            v.ring_store.crash_after_store_at = Some(*ring.stores.borrow());
            assert!(is_unsettled(v.rotate()));
            drop(v);
            let n = Some(*ring.stores.borrow());
            let mut rs = MemKeyring { saved: ring.saved.clone(), stores: ring.stores.clone(), ..Default::default() };
            if stored {
                rs.crash_after_store_at = n;
            } else {
                rs.unsettled_store_at = n;
            }
            assert!(is_unsettled(V::open_fast(fs.restart(), rs, dir(), rng())), "набор сохранён: {stored}");
            let (v, rep) = reopen(&fs, &ring).unwrap();
            assert!(rep.rotation_pending.is_none());
            assert_eq!((v.epoch(), epochs(&ring)), (2, (vec![2], 0)));
            assert_eq!(content(&v), before);
        }
    }

    #[test]
    fn create_reports_unsettled_keyring() {
        for stored in [true, false] {
            let (fs, ring) = (MemFs::new(), MemKeyring::default());
            let mut rs = ring.clone();
            if stored {
                rs.crash_after_store_at = Some(0);
            } else {
                rs.unsettled_store_at = Some(0);
            }
            assert!(is_unsettled(V::create(fs.restart(), rs, dir(), rng())));
            assert!(fs.files.borrow().is_empty(), "ни одного файла хранилища");
            if stored {
                assert!(reopen(&fs, &ring).unwrap().1.initialized_empty);
            } else {
                assert!(V::create(fs.restart(), ring.clone(), dir(), rng()).is_ok());
            }
        }
    }

    #[test]
    fn ordinary_store_error_does_not_freeze_vault() {
        // Начало ротации: действует прежний набор — экземпляр продолжает работать.
        let (fs, ring, _) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.ring_store.fail_store_at = Some(*ring.stores.borrow());
        assert!(matches!(v.rotate(), Err(VaultError::Keyring(_))));
        assert_eq!(epochs(&ring), (vec![1], 0));
        v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
        v.save().unwrap();
        v.rotate().unwrap();
        assert_eq!(epochs(&ring), (vec![2], 0));
        // Конец ротации: оба ключа на месте, повтор в том же экземпляре её завершает.
        let (fs, ring, before) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.ring_store.fail_store_at = Some(*ring.stores.borrow() + 1);
        assert!(matches!(v.rotate(), Err(VaultError::Keyring(_))));
        assert_eq!(epochs(&ring), (vec![1, 2], 2));
        v.save().unwrap();
        v.rotate().unwrap();
        assert_eq!(epochs(&ring), (vec![2], 0));
        assert_eq!(content(&v), before);
        // open(): обычная ошибка по-прежнему в rotation_pending, хранилище открыто.
        let (fs, ring, before) = prepared();
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.ring_store.fail_store_at = Some(*ring.stores.borrow() + 1);
        assert!(v.rotate().is_err());
        drop(v);
        let rs = MemKeyring { saved: ring.saved.clone(), stores: ring.stores.clone(), fail_store_at: Some(*ring.stores.borrow()), ..Default::default() };
        let (mut v, rep) = V::open_fast(fs.restart(), rs, dir(), rng()).unwrap();
        assert!(matches!(rep.rotation_pending, Some(VaultError::Keyring(_))));
        assert_eq!(content(&v), before);
        v.save().unwrap();
    }

    // ---------- create(): новое хранилище не создаётся рядом со следами прежнего ----------

    /// create() с правилами ошибок и новым, пустым набором ключей.
    fn try_create(fs: &MemFs, rules: Vec<Rule>) -> (Result<V, VaultError>, MemKeyring) {
        let ring = MemKeyring::default();
        let disk = MemFs { files: fs.files.clone(), rules, ..Default::default() };
        (V::create(disk, ring.clone(), dir(), rng()), ring)
    }

    #[test]
    fn create_refuses_next_to_old_vault_traces() {
        let traces = [
            "vault.atv.corrupt-1",
            "vault.atv.corrupt-7",
            "vault.atv.1.corrupt-1",
            "vault.atv.2.corrupt-3",
            "vault.atv.3.corrupt-12",
            MAIN_TMP,
            SHIFT_TMP,
            GENS[0],
            GENS[1],
            GENS[2],
            GEN_HINT,
        ];
        for name in traces {
            for data in [vec![], vec![1, 2, 3]] {
                // exists() отвечает верно либо скрывает файл: решение — по списку папки.
                for hidden in [false, true] {
                    let fs = MemFs::new();
                    put(&fs, name, data.clone());
                    put(&fs, "notes.txt", vec![9]);
                    let snap = fs.snapshot();
                    let rules = if hidden { vec![Rule { op: "exists", name, code: 0, times: 0, after: 0 }] } else { vec![] };
                    let (r, ring) = try_create(&fs, rules);
                    assert_eq!(r.unwrap_err(), VaultError::NoReadableVault, "{name}");
                    assert!(*fs.files.borrow() == *snap.borrow(), "{name}: диск изменён");
                    assert!(ring.saved.borrow().is_none(), "{name}: набор ключей создан");
                    assert_eq!(*ring.stores.borrow(), 0, "{name}: store() вызывался");
                }
            }
        }
        // Сам vault.atv: прежняя ошибка, а если exists() его скрыл — его находит список.
        for (hidden, expect) in [(false, VaultError::AlreadyExists), (true, VaultError::NoReadableVault)] {
            let fs = MemFs::new();
            put(&fs, MAIN, vec![1, 2, 3]);
            let snap = fs.snapshot();
            let rules = if hidden { vec![Rule { op: "exists", name: MAIN, code: 0, times: 0, after: 0 }] } else { vec![] };
            let (r, ring) = try_create(&fs, rules);
            assert_eq!(r.unwrap_err(), expect);
            assert!(*fs.files.borrow() == *snap.borrow());
            assert!(ring.saved.borrow().is_none());
        }
    }

    #[test]
    fn create_refuses_after_total_damage_and_lost_keys() {
        // Настоящий путь: все версии повреждены и отложены, затем пропал набор ключей.
        let (fs, ring, _) = prepared();
        for n in [MAIN, GENS[0], GENS[1], GENS[2]] {
            fs.files.borrow_mut().get_mut(&dir().join(n)).unwrap()[70] ^= 1;
        }
        assert_eq!(reopen(&fs, &ring).unwrap_err(), VaultError::NoReadableVault);
        let snap = fs.snapshot();
        let (r, lost) = try_create(&fs, vec![]);
        assert_eq!(r.unwrap_err(), VaultError::NoReadableVault);
        assert!(*fs.files.borrow() == *snap.borrow(), "диск изменён");
        assert!(lost.saved.borrow().is_none());
    }

    #[test]
    fn create_fails_when_directory_cannot_be_listed() {
        for code in [5, 1117] {
            for with_trace in [false, true] {
                let fs = MemFs::new();
                if with_trace {
                    put(&fs, "vault.atv.corrupt-1", vec![1, 2, 3]);
                }
                let snap = fs.snapshot();
                let (r, ring) = try_create(&fs, vec![Rule { op: "list", name: "", code, times: usize::MAX, after: 0 }]);
                let err = r.unwrap_err();
                assert!(matches!(err, VaultError::Io { code: Some(c), .. } if c == code), "{err}");
                assert!(*fs.files.borrow() == *snap.borrow(), "код {code}: диск изменён");
                assert!(ring.saved.borrow().is_none(), "код {code}: набор ключей создан");
                // Список снова доступен: решает содержимое папки.
                assert_eq!(try_create(&fs, vec![]).0.is_ok(), !with_trace);
            }
        }
    }

    #[test]
    fn create_works_in_new_directory() {
        // Пустая папка и папка с посторонними файлами; они остаются как были.
        let foreign = ["notes.txt", "atom.json", ".lock", "my-vault.atv", "vault.gen.bak"];
        for names_in_dir in [&foreign[..0], &foreign[..]] {
            let fs = MemFs::new();
            for n in names_in_dir {
                put(&fs, n, vec![7; 3]);
            }
            let (r, ring) = try_create(&fs, vec![]);
            let mut v = r.unwrap();
            assert!(v.is_empty());
            assert_eq!(epochs(&ring), (vec![1], 0));
            v.add_entry("https://a.example", "a", "", b"p", 1).unwrap();
            v.save().unwrap();
            drop(v);
            assert_eq!(reopen(&fs, &ring).unwrap().0.len(), 1);
            for n in names_in_dir {
                assert_eq!(bytes_of(&fs, n), vec![7; 3], "{n}");
            }
        }
    }

    #[test]
    fn create_on_real_file_system() {
        let d = std::env::temp_dir().join(format!("atom-vault-create-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("vault.atv.2.corrupt-3"), b"old").unwrap();
        let ring = MemKeyring::default();
        let err = Vault::create(StdFs, ring.clone(), d.clone(), rng()).map(|_| ()).unwrap_err();
        assert_eq!(err, VaultError::NoReadableVault);
        assert!(ring.saved.borrow().is_none());
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        assert_eq!(std::fs::read(d.join("vault.atv.2.corrupt-3")).unwrap(), b"old");
        std::fs::remove_file(d.join("vault.atv.2.corrupt-3")).unwrap();
        assert!(Vault::create(StdFs, ring, d.clone(), rng()).is_ok());
        // Папки нет вовсе: ошибка до создания ключа, сама папка не появляется.
        std::fs::remove_dir_all(&d).unwrap();
        let ring = MemKeyring::default();
        assert!(matches!(Vault::create(StdFs, ring.clone(), d.clone(), rng()).map(|_| ()), Err(VaultError::Io { .. })));
        assert!(ring.saved.borrow().is_none() && !d.exists());
    }

    // ---------- Символические ссылки: след прежнего хранилища может быть и ссылкой ----------

    /// Настоящая ссылка. Если система не разрешает её создать, тест падает, а не считается
    /// пройденным: на Windows нужны права администратора или режим разработчика.
    fn symlink(target: &Path, link: &Path, to_dir: bool) {
        #[cfg(windows)]
        let r = if to_dir { std::os::windows::fs::symlink_dir(target, link) } else { std::os::windows::fs::symlink_file(target, link) };
        #[cfg(unix)]
        let r = {
            let _ = to_dir;
            std::os::unix::fs::symlink(target, link)
        };
        r.unwrap_or_else(|e| panic!("ПРОВЕРКА НЕ ПРОВЕДЕНА: система не дала создать символическую ссылку: {e}"));
    }

    /// Новая папка `vault` и рядом, вне её, цели ссылок.
    fn link_dirs(test: &str) -> (PathBuf, PathBuf, PathBuf) {
        let root = std::env::temp_dir().join(format!("atom-vault-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (d, out) = (root.join("vault"), root.join("outside"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::create_dir_all(out.join("folder")).unwrap();
        std::fs::write(out.join("old"), b"old vault").unwrap();
        (root, d, out)
    }

    #[test]
    fn create_refuses_next_to_symlinked_traces() {
        let (root, d, out) = link_dirs("symlink-trace");
        // Цель — файл, папка или её нет вовсе (битая ссылка).
        for (target, to_dir) in [("old", false), ("folder", true), ("missing", false)] {
            for name in ["vault.atv.corrupt-1", "vault.atv.1", MAIN_TMP, GEN_HINT] {
                let case = format!("{name} → {target}");
                let link = d.join(name);
                symlink(&out.join(target), &link, to_dir);
                let kind = std::fs::read_dir(&d).unwrap().next().unwrap().unwrap().file_type().unwrap();
                assert!(kind.is_symlink() && !kind.is_file() && !kind.is_dir(), "{case}: ссылка — не файл и не папка");
                assert_eq!(StdFs.list(&d).unwrap(), vec![name.to_string()], "{case}: ссылка есть в списке");

                let ring = MemKeyring::default();
                let err = Vault::create(StdFs, ring.clone(), d.clone(), rng()).map(|_| ()).unwrap_err();
                assert_eq!(err, VaultError::NoReadableVault, "{case}");
                assert!(ring.saved.borrow().is_none(), "{case}: набор ключей создан");
                assert_eq!(*ring.stores.borrow(), 0, "{case}: store() вызывался");
                assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1, "{case}: в папке появились файлы");
                assert_eq!(std::fs::read_link(&link).unwrap(), out.join(target), "{case}: ссылка изменена");
                assert_eq!(std::fs::read(out.join("old")).unwrap(), b"old vault", "{case}: цель изменена");
                assert_eq!(std::fs::read_dir(out.join("folder")).unwrap().count(), 0, "{case}");
                assert!(!out.join("missing").exists(), "{case}");

                if to_dir && cfg!(windows) {
                    std::fs::remove_dir(&link).unwrap();
                } else {
                    std::fs::remove_file(&link).unwrap();
                }
            }
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn foreign_symlinks_do_not_block_create() {
        let (root, d, out) = link_dirs("symlink-foreign");
        symlink(&out.join("old"), &d.join("notes.txt"), false);
        symlink(&out.join("folder"), &d.join("backup"), true);
        symlink(&out.join("missing"), &d.join("my-vault.atv"), false);
        let ring = MemKeyring::default();
        let mut v = Vault::create(StdFs, ring.clone(), d.clone(), rng()).unwrap();
        v.add_entry("https://a.example", "a", "", b"p", 1).unwrap();
        v.save().unwrap();
        drop(v);
        assert_eq!(Vault::open(StdFs, ring, d.clone(), rng()).unwrap().0.len(), 1);
        for (name, target) in [("notes.txt", "old"), ("backup", "folder"), ("my-vault.atv", "missing")] {
            assert_eq!(std::fs::read_link(d.join(name)).unwrap(), out.join(target), "{name}");
        }
        assert_eq!(std::fs::read(out.join("old")).unwrap(), b"old vault");
        std::fs::remove_dir_all(&root).unwrap();
    }

    // ---------- exists(): ошибка доступа — не «файла нет» ----------

    /// Проверка наличия файла даёт ошибку `code`, само чтение работает.
    fn stat_error(name: &'static str, code: i32) -> Rule {
        Rule { op: "exists", name, code, times: usize::MAX, after: 0 }
    }

    #[test]
    fn hidden_generation_is_never_overwritten() {
        // Место поколения не считается свободным, если его наличие не удалось проверить.
        for name in [MAIN, GENS[0], GENS[1], GENS[2]] {
            for code in [5, 1117] {
                let case = format!("{name}, код {code}");
                let (fs, ring, _) = prepared();
                let old = mabc(&fs);
                let (mut v, _) = reopen(&fs, &ring).unwrap();
                v.fs.rules = vec![stat_error(name, code)];
                v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
                let expect = content(&v);
                assert!(v.save().unwrap().backup_copied, "{case}");
                assert_history(&case, &fs, &ring, [&old[0], &old[1], &old[2]]);
                assert_eq!(content(&reopen(&fs, &ring).unwrap().0), expect, "{case}");
            }
        }
    }

    #[test]
    fn unreadable_generation_stops_shift() {
        // Не читается и само содержимое: ни одно поколение не сдвинуто и не перезаписано.
        for name in GENS {
            let (fs, ring, _) = prepared();
            let before = gens_snapshot(&fs);
            let (mut v, _) = reopen(&fs, &ring).unwrap();
            v.fs.rules = vec![stat_error(name, 5), Rule { op: "read", name, code: 5, times: usize::MAX, after: 0 }];
            let rep = v.save().unwrap();
            assert!(!rep.backup_copied && !rep.notes.is_empty(), "{name}");
            assert!(gens_snapshot(&fs) == before, "{name}: поколения изменены");
        }
    }

    #[test]
    fn hidden_damaged_generation_keeps_old_key() {
        for name in GENS {
            let (fs, ring, before) = prepared();
            let mut b = bytes_of(&fs, name);
            *b.last_mut().unwrap() ^= 1;
            put(&fs, name, b);
            let snap = fs.snapshot();
            let (mut v, _) = reopen(&fs, &ring).unwrap();
            v.fs.rules = vec![stat_error(name, 5)];
            assert_eq!(v.rotate().unwrap_err(), VaultError::RotationBlocked { file: name, problem: FileProblem::Auth });
            assert_eq!(epochs(&ring), (vec![1], 0), "{name}: ключ не удалён");
            assert!(*fs.files.borrow() == *snap.borrow(), "{name}: диск изменён");
            assert_eq!(content(&v), before);
        }
    }

    #[test]
    fn unknown_marker_state_blocks_replacing_main() {
        // Сдвиг остановлен на последнем шаге; наличие .1.tmp проверить нельзя.
        for code in [5, 1117] {
            let (fs, ring, mut v, old, expect) = failed_last_step();
            let snap = fs.snapshot();
            v.fs.rules = vec![stat_error(SHIFT_TMP, code)];
            assert!(matches!(v.save(), Err(VaultError::HistoryPending(_))), "код {code}");
            for n in [MAIN, SHIFT_TMP, GENS[0], GENS[1], GENS[2]] {
                let p = dir().join(n);
                assert!(fs.files.borrow().get(&p) == snap.borrow().get(&p), "код {code}: {n} изменён");
            }
            v.fs.rules.clear();
            v.save().unwrap();
            assert_history("проверка снова доступна", &fs, &ring, [&old[0], &old[1], &old[2]]);
            assert_eq!(content(&reopen(&fs, &ring).unwrap().0), expect);
        }
        // Открытие без vault.atv.tmp: сдвиг не объявляется завершённым, диск не тронут.
        let (fs, ring, v, old, _) = failed_last_step();
        drop(v);
        fs.files.borrow_mut().remove(&dir().join(MAIN_TMP));
        let snap = fs.snapshot();
        let (_, rep) = open_with(&fs, &ring, vec![stat_error(SHIFT_TMP, 5)]).unwrap();
        assert!(rep.history_pending && !rep.notes.is_empty());
        assert!(*fs.files.borrow() == *snap.borrow(), "диск изменён");
        assert!(!reopen(&fs, &ring).unwrap().1.history_pending);
        assert_history("повторное открытие", &fs, &ring, [&old[0], &old[1], &old[2]]);
    }

    #[test]
    fn quarantine_needs_a_proven_free_name() {
        // Нельзя узнать, свободно ли имя .corrupt-1: повреждённый файл не переносится.
        let (fs, ring, _) = prepared();
        fs.files.borrow_mut().get_mut(&dir().join(GENS[2])).unwrap()[0] ^= 0xFF;
        let before = gens_snapshot(&fs);
        let (mut v, _) = reopen(&fs, &ring).unwrap();
        v.fs.rules = vec![stat_error("vault.atv.3.corrupt-1", 5)];
        let rep = v.save().unwrap();
        assert!(!rep.backup_copied && rep.quarantined.is_empty() && !rep.notes.is_empty());
        assert!(gens_snapshot(&fs) == before);
        assert!(!names(&fs).contains(&"vault.atv.3.corrupt-1".to_string()));
        // То же при открытии: повреждённый vault.atv остаётся на месте, открытие — ошибка.
        let (fs, ring, _) = prepared();
        fs.files.borrow_mut().get_mut(&dir().join(MAIN)).unwrap()[70] ^= 1;
        let snap = fs.snapshot();
        let err = open_with(&fs, &ring, vec![stat_error("vault.atv.corrupt-1", 5)]).unwrap_err();
        assert!(matches!(err, VaultError::Io { code: Some(5), .. }), "{err}");
        assert!(*fs.files.borrow() == *snap.borrow(), "диск изменён");
    }

    #[test]
    fn create_stops_when_presence_is_unknown() {
        for code in [5, 1117] {
            for present in [false, true] {
                let fs = MemFs::new();
                if present {
                    put(&fs, MAIN, vec![1, 2, 3]);
                }
                let snap = fs.snapshot();
                let (r, ring) = try_create(&fs, vec![stat_error(MAIN, code)]);
                let err = r.unwrap_err();
                assert!(matches!(err, VaultError::Io { code: Some(c), .. } if c == code), "{err}");
                assert!(*fs.files.borrow() == *snap.borrow());
                assert!(ring.saved.borrow().is_none() && *ring.stores.borrow() == 0);
            }
        }
    }

    #[test]
    fn unreadable_gen_hint_is_not_overwritten() {
        // vault.gen говорит об откате, но не читается: предупреждение не теряется навсегда.
        let (fs, ring, _) = prepared();
        put(&fs, GEN_HINT, b"99".to_vec());
        for rules in [
            vec![Rule { op: "read", name: GEN_HINT, code: 1117, times: usize::MAX, after: 0 }],
            vec![stat_error(GEN_HINT, 5), Rule { op: "read", name: GEN_HINT, code: 5, times: usize::MAX, after: 0 }],
        ] {
            let (_, rep) = open_with(&fs, &ring, rules).unwrap();
            assert!(!rep.notes.is_empty(), "непрочитанная подсказка отмечена");
            assert_eq!(bytes_of(&fs, GEN_HINT), b"99".to_vec(), "vault.gen перезаписан");
        }
        assert!(open_with(&fs, &ring, vec![stat_error(GEN_HINT, 5)]).unwrap().1.rollback_warning);
        assert!(reopen(&fs, &ring).unwrap().1.rollback_warning);
    }

    #[test]
    fn real_exists_reports_errors() {
        let (root, d, out) = link_dirs("exists");
        std::fs::write(d.join("file"), b"1").unwrap();
        symlink(&out.join("missing"), &d.join("dangling"), false);
        assert!(StdFs.exists(&d.join("file")).unwrap());
        assert!(StdFs.exists(&d.join("dangling")).unwrap(), "имя занято битой ссылкой");
        assert!(!StdFs.exists(&d.join("none")).unwrap());
        assert!(!StdFs.exists(&root.join("no-dir").join("none")).unwrap());
        // Имя, которое система проверить не может: Path::exists() отвечает «нет».
        let bad = d.join("a\0b");
        assert!(!bad.exists());
        assert!(StdFs.exists(&bad).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    // ---------- Ревью c44d815: «не удалось проверить» — не разрешение удалять или писать ----------

    const ERR_CODES: [i32; 5] = [5, 32, 33, 23, 1117];

    /// Ошибка проверки наличия, начиная со второй проверки этого имени.
    fn stat_error_later(name: &'static str, code: i32) -> Rule {
        Rule { after: 1, ..stat_error(name, code) }
    }

    /// Удаление отказывает и считает попытки: `after` остаётся 1000, если их не было.
    fn count_removes(name: &'static str) -> Rule {
        Rule { op: "remove", name, code: 5, times: usize::MAX, after: 1000 }
    }

    fn remove_attempts(v: &V) -> usize {
        v.fs.rules.iter().filter(|r| r.op == "remove").map(|r| 1000 - r.after).sum()
    }

    #[test]
    fn marker_is_kept_when_its_presence_is_unknown() {
        for code in ERR_CODES {
            // save(): .1 уже равна vault.atv, .1.tmp ещё лежит.
            let (fs, ring, mut v, old, expect) = failed_last_step();
            put(&fs, GENS[0], old[0].clone());
            let snap = fs.snapshot();
            v.fs.rules = vec![stat_error_later(SHIFT_TMP, code), count_removes(SHIFT_TMP)];
            assert!(matches!(v.save(), Err(VaultError::HistoryPending(_))), "код {code}: сдвиг объявлен завершённым");
            assert_eq!(remove_attempts(&v), 0, "код {code}: попытка удалить маркер");
            for n in [MAIN, SHIFT_TMP, GENS[0], GENS[1], GENS[2]] {
                let p = dir().join(n);
                assert!(fs.files.borrow().get(&p) == snap.borrow().get(&p), "код {code}: {n} изменён");
            }
            v.fs.rules.clear();
            v.save().unwrap();
            assert_history("доступ восстановлен", &fs, &ring, [&old[0], &old[1], &old[2]]);
            assert_eq!(content(&reopen(&fs, &ring).unwrap().0), expect);

            // open(): переносов не было, .1.tmp — лишняя копия vault.atv.
            for all_checks in [false, true] {
                let (fs, ring, before) = prepared();
                put(&fs, SHIFT_TMP, bytes_of(&fs, MAIN));
                let snap = fs.snapshot();
                let rule = if all_checks { stat_error(SHIFT_TMP, code) } else { stat_error_later(SHIFT_TMP, code) };
                let (v, rep) = open_with(&fs, &ring, vec![rule, count_removes(SHIFT_TMP)]).unwrap();
                assert!(rep.history_pending && !rep.notes.is_empty(), "код {code}");
                assert_eq!(remove_attempts(&v), 0, "код {code}: попытка удалить маркер при открытии");
                assert!(*fs.files.borrow() == *snap.borrow(), "код {code}: диск изменён");
                assert_eq!(content(&v), before);
                drop(v);
                assert!(!reopen(&fs, &ring).unwrap().1.history_pending);
                assert!(!names(&fs).contains(&SHIFT_TMP.to_string()));
            }
        }
    }

    #[test]
    fn leftover_tmp_is_removed_only_when_known_to_exist() {
        for name in ["vault.atv.1.rot.tmp", "vault.atv.2.rot.tmp", "vault.atv.3.rot.tmp", "vault.gen.tmp"] {
            // Файла нет: удаление не вызывается, сообщать не о чем.
            let (fs, ring, before) = prepared();
            let snap = fs.snapshot();
            let (v, rep) = open_with(&fs, &ring, vec![count_removes(name)]).unwrap();
            assert_eq!(remove_attempts(&v), 0, "{name}");
            assert!(rep.cleanup_pending.is_empty() && rep.notes.is_empty(), "{name}");
            assert!(*fs.files.borrow() == *snap.borrow(), "{name}");

            // Файл есть: убран, остальное не тронуто.
            put(&fs, name, vec![7; 9]);
            let (_, rep) = reopen(&fs, &ring).unwrap();
            assert!(rep.cleanup_pending.is_empty(), "{name}");
            assert!(*fs.files.borrow() == *snap.borrow(), "{name}: не убран");

            for code in ERR_CODES {
                let case = format!("{name}, код {code}");
                // Наличие проверить не удалось; удаление, если бы его вызвали, прошло бы или нет.
                for remove_fails in [false, true] {
                    put(&fs, name, vec![7; 9]);
                    let with = fs.snapshot();
                    let mut rules = vec![stat_error(name, code)];
                    rules.push(if remove_fails { Rule { after: 0, ..count_removes(name) } } else { count_removes(name) });
                    let (v, rep) = open_with(&fs, &ring, rules).unwrap();
                    if !remove_fails {
                        assert_eq!(remove_attempts(&v), 0, "{case}: попытка удаления");
                    }
                    assert!(*fs.files.borrow() == *with.borrow(), "{case}: диск изменён");
                    assert_eq!(rep.cleanup_pending, vec![name], "{case}");
                    assert!(!rep.notes.is_empty(), "{case}");
                    assert_eq!(content(&v), before, "{case}");
                }
                // Файл есть, но не удаляется: он на месте, и это видно в отчёте.
                let with = fs.snapshot();
                let (_, rep) = open_with(&fs, &ring, vec![Rule { code, after: 0, ..count_removes(name) }]).unwrap();
                assert!(*fs.files.borrow() == *with.borrow(), "{case}");
                assert_eq!(rep.cleanup_pending, vec![name], "{case}");
                // Доступ восстановлен.
                let (_, rep) = reopen(&fs, &ring).unwrap();
                assert!(rep.cleanup_pending.is_empty() && rep.notes.is_empty(), "{case}");
                assert!(*fs.files.borrow() == *snap.borrow(), "{case}: не убран");
            }
        }
    }

    #[test]
    fn unknown_rotation_tmp_is_not_overwritten() {
        for name in ["vault.atv.1.rot.tmp", "vault.atv.2.rot.tmp", "vault.atv.3.rot.tmp"] {
            for code in ERR_CODES {
                let (fs, ring, before) = prepared();
                put(&fs, name, vec![7; 9]);
                let (mut v, _) = open_with(&fs, &ring, vec![stat_error(name, code)]).unwrap();
                let err = v.rotate().unwrap_err();
                assert!(matches!(err, VaultError::Io { code: Some(c), .. } if c == code), "{name}: {err}");
                assert_eq!(bytes_of(&fs, name), vec![7; 9], "{name}, код {code}: перезаписан");
                assert_eq!(epochs(&ring), (vec![1, 2], 2), "{name}: оба ключа на месте");
                drop(v);
                let (v, rep) = reopen(&fs, &ring).unwrap();
                assert!(rep.rotation_resumed, "{name}");
                assert_eq!(epochs(&ring), (vec![2], 0));
                assert_eq!(content(&v), before);
            }
        }
    }

    /// Открытие и сохранение не трогают `vault.gen`; оба раза это видно в отчёте.
    fn assert_hint_untouched(case: &str, data: &[u8], rules: &[Rule]) -> (MemFs, MemKeyring) {
        let (fs, ring, _) = prepared();
        put(&fs, GEN_HINT, data.to_vec());
        let (mut v, rep) = open_with(&fs, &ring, rules.to_vec()).unwrap();
        assert!(rep.notes.iter().any(|n| n.contains("vault.gen")), "{case}: {:?}", rep.notes);
        assert_eq!(bytes_of(&fs, GEN_HINT), data, "{case}: открытие перезаписало vault.gen");
        v.add_entry("https://d.example", "d", "", b"p", 4).unwrap();
        let expect = content(&v);
        let rep = v.save().unwrap();
        assert!(!rep.gen_hint_written && !rep.notes.is_empty(), "{case}");
        assert_eq!(bytes_of(&fs, GEN_HINT), data, "{case}: сохранение перезаписало vault.gen");
        drop(v);
        assert_eq!(content(&open_with(&fs, &ring, rules.to_vec()).unwrap().0), expect, "{case}: данные сохранены");
        (fs, ring)
    }

    #[test]
    fn unusable_gen_hint_is_never_overwritten() {
        // Больше 32 байт: число, пробелы после числа, посторонний файл.
        for data in [vec![b'9'; 33], [b"99".to_vec(), vec![b' '; 40]].concat(), vec![0xFF; 4096]] {
            assert_hint_untouched("больше предела", &data, &[]);
        }
        // Прочитан, но это не поколение.
        for data in [&b""[..], b"abc", b"-1", b"\0\0\0", b"12 13", b"\xFF\xFE", b"99999999999999999999999"] {
            assert_hint_untouched("не число", data, &[]);
        }
        for code in ERR_CODES {
            let read = Rule { op: "read", name: GEN_HINT, code, times: usize::MAX, after: 0 };
            for rules in [vec![read.clone()], vec![read, stat_error(GEN_HINT, code)]] {
                let (fs, ring) = assert_hint_untouched("ошибка чтения", b"99", &rules);
                // Доступ восстановлен: предупреждение об откате не потеряно.
                assert!(reopen(&fs, &ring).unwrap().1.rollback_warning, "код {code}");
            }
            // Ошибка только проверки наличия: решает чтение, 99 прочитано.
            let (fs, ring, _) = prepared();
            put(&fs, GEN_HINT, b"99".to_vec());
            assert!(open_with(&fs, &ring, vec![stat_error(GEN_HINT, code)]).unwrap().1.rollback_warning);
            assert_eq!(bytes_of(&fs, GEN_HINT), b"99");
        }
        // Файла нет — подсказка создаётся, как раньше; ровно 32 байта — в пределах.
        let (fs, ring, _) = prepared();
        let good = bytes_of(&fs, GEN_HINT);
        fs.files.borrow_mut().remove(&dir().join(GEN_HINT));
        assert!(reopen(&fs, &ring).unwrap().1.notes.is_empty());
        assert_eq!(bytes_of(&fs, GEN_HINT), good);
        put(&fs, GEN_HINT, [b"99".to_vec(), vec![b' '; 30]].concat());
        assert!(reopen(&fs, &ring).unwrap().1.rollback_warning);
    }

    #[test]
    fn unknown_gen_tmp_is_not_overwritten() {
        for code in ERR_CODES {
            let (fs, ring, _) = prepared();
            put(&fs, "vault.gen.tmp", vec![7; 9]);
            let hint = bytes_of(&fs, GEN_HINT);
            let (mut v, _) = open_with(&fs, &ring, vec![stat_error("vault.gen.tmp", code)]).unwrap();
            let rep = v.save().unwrap();
            assert!(!rep.gen_hint_written && !rep.notes.is_empty());
            assert_eq!(bytes_of(&fs, "vault.gen.tmp"), vec![7; 9], "код {code}: перезаписан");
            assert_eq!(bytes_of(&fs, GEN_HINT), hint);
            drop(v);
            assert!(reopen(&fs, &ring).unwrap().1.cleanup_pending.is_empty());
        }
    }

    /// Сторож: имя, проверка которого ответила ошибкой, нельзя удалять и перезаписывать, пока
    /// его состояние не установлено заново успешной проверкой, чтением или собственной записью.
    struct Watch {
        disk: MemFs,
        unknown: Vec<PathBuf>,
        /// Нарушения и число неудачных проверок: живут и после неудачного открытия.
        log: Rc<RefCell<(Vec<String>, usize)>>,
    }

    impl Watch {
        fn touch(&mut self, op: &str, path: &Path) {
            if self.unknown.iter().any(|p| p == path) {
                self.log.borrow_mut().0.push(format!("{op} {}", path.file_name().unwrap().to_string_lossy()));
            }
        }
        fn known(&mut self, path: &Path, ok: bool) {
            if ok {
                self.unknown.retain(|p| p != path);
            }
        }
    }

    impl FsOps for Watch {
        fn read(&mut self, path: &Path, max: u64) -> io::Result<Vec<u8>> {
            let r = self.disk.read(path, max);
            self.known(path, r.is_ok() || r.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::NotFound));
            r
        }
        fn write_synced(&mut self, path: &Path, data: &[u8]) -> io::Result<()> {
            self.touch("запись", path);
            let r = self.disk.write_synced(path, data);
            self.known(path, r.is_ok());
            r
        }
        fn copy_synced(&mut self, from: &Path, to: &Path) -> io::Result<()> {
            self.touch("копия", to);
            let r = self.disk.copy_synced(from, to);
            self.known(to, r.is_ok());
            r
        }
        fn rename_replace(&mut self, from: &Path, to: &Path) -> io::Result<()> {
            self.touch("перенос из", from);
            self.touch("перенос в", to);
            let r = self.disk.rename_replace(from, to);
            self.known(to, r.is_ok());
            r
        }
        fn remove(&mut self, path: &Path) -> io::Result<()> {
            self.touch("удаление", path);
            self.disk.remove(path)
        }
        fn exists(&mut self, path: &Path) -> io::Result<bool> {
            let r = self.disk.exists(path);
            self.known(path, r.is_ok());
            if r.is_err() {
                self.log.borrow_mut().1 += 1;
                self.unknown.push(path.to_path_buf());
            }
            r
        }
        fn list(&mut self, dir: &Path) -> io::Result<Vec<String>> {
            self.disk.list(dir)
        }
    }

    #[test]
    fn unknown_presence_never_leads_to_a_change() {
        const NAMES: [&str; 14] = [
            MAIN,
            MAIN_TMP,
            SHIFT_TMP,
            GENS[0],
            GENS[1],
            GENS[2],
            GEN_HINT,
            "vault.gen.tmp",
            "vault.atv.1.rot.tmp",
            "vault.atv.2.rot.tmp",
            "vault.atv.3.rot.tmp",
            "vault.atv.corrupt-1",
            "vault.atv.1.corrupt-1",
            "vault.atv.2.corrupt-1",
        ];
        let leftovers = |fs: &MemFs| {
            for n in ["vault.atv.1.rot.tmp", "vault.atv.2.rot.tmp", "vault.atv.3.rot.tmp", "vault.gen.tmp"] {
                put(fs, n, vec![7; 9]);
            }
        };
        let mut scenes = Vec::new();
        let (fs, ring, _) = prepared();
        scenes.push(("обычное", fs, ring));
        let (fs, ring, _) = prepared();
        leftovers(&fs);
        put(&fs, SHIFT_TMP, bytes_of(&fs, MAIN));
        scenes.push(("остатки и лишний маркер", fs, ring));
        let (fs, ring, ..) = failed_last_step();
        leftovers(&fs);
        scenes.push(("незавершённый сдвиг", fs, ring));
        for broken in [MAIN, GENS[0], GENS[1]] {
            let (fs, ring, _) = prepared();
            leftovers(&fs);
            put(&fs, broken, vec![9; 200]);
            scenes.push((broken, fs, ring));
        }
        let (mut runs, mut hit, mut bad) = (0, 0, Vec::new());
        for (scene, fs, ring) in &scenes {
            for name in NAMES {
                // 5 повторяется, 1117 — нет; постоянная ошибка и разовая (четыре попытки подряд).
                for (code, times) in [(5, usize::MAX), (5, 4), (1117, usize::MAX), (1117, 1)] {
                    for after in 0.. {
                        let disk = MemFs { files: fs.snapshot(), rules: vec![Rule { op: "exists", name, code, times, after }], ..Default::default() };
                        let log = Rc::new(RefCell::new((Vec::new(), 0)));
                        let watch = Watch { disk, unknown: Vec::new(), log: log.clone() };
                        let copy = MemKeyring { saved: Rc::new(RefCell::new(ring.saved.borrow().clone())), ..Default::default() };
                        let case = format!("{scene}: {name}, код {code}, раз {times}, после {after}");
                        runs += 1;
                        // Ошибка открытия — допустимый исход; нарушения до неё тоже видны.
                        if let Ok((mut v, _)) = Vault::open_fast(watch, copy, dir(), rng()) {
                            let _ = v.save();
                            let _ = v.rotate();
                            let _ = v.save();
                        }
                        let log = log.borrow();
                        if log.1 == 0 {
                            break; // столько проверок этого имени не бывает
                        }
                        hit += 1;
                        if !log.0.is_empty() {
                            bad.push(format!("{case}: {:?}", log.0));
                        }
                    }
                }
            }
        }
        assert!(bad.is_empty(), "{} нарушений из {hit}, первое — {}", bad.len(), bad[0]);
        println!("сторож: {runs} прогонов, ошибка проверки случилась в {hit}");
        assert!(hit > 300, "{runs} прогонов, проверка отказала в {hit}");
    }

    #[test]
    fn real_oversized_gen_hint_is_kept() {
        let (root, d, _) = link_dirs("gen-size");
        let ring = MemKeyring::default();
        let mut v = Vault::create(StdFs, ring.clone(), d.clone(), rng()).unwrap();
        v.save().unwrap();
        drop(v);
        for data in [vec![b'9'; 33], b"abc".to_vec(), Vec::new()] {
            std::fs::write(d.join(GEN_HINT), &data).unwrap();
            let (mut v, rep) = Vault::open(StdFs, ring.clone(), d.clone(), rng()).unwrap();
            assert!(rep.notes.iter().any(|n| n.contains("vault.gen")), "{:?}", rep.notes);
            assert!(!v.save().unwrap().gen_hint_written);
            assert_eq!(std::fs::read(d.join(GEN_HINT)).unwrap(), data);
        }
        std::fs::remove_file(d.join(GEN_HINT)).unwrap();
        assert!(Vault::open(StdFs, ring, d.clone(), rng()).unwrap().1.notes.is_empty());
        assert!(d.join(GEN_HINT).exists());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn unknown_presence_after_removal_is_not_success() {
        for code in ERR_CODES {
            // Лишний маркер удалён (или нет), но перепроверить не удалось: сдвиг не завершён.
            for remove_fails in [false, true] {
                let (fs, ring, _) = prepared();
                put(&fs, SHIFT_TMP, bytes_of(&fs, MAIN));
                let mut rules = vec![Rule { after: 2, ..stat_error(SHIFT_TMP, code) }];
                if remove_fails {
                    rules.push(Rule { after: 0, ..count_removes(SHIFT_TMP) });
                }
                let (_, rep) = open_with(&fs, &ring, rules).unwrap();
                assert!(rep.history_pending, "код {code}, удаление отказало: {remove_fails}");
                assert!(!reopen(&fs, &ring).unwrap().1.history_pending);
            }
            // Копия в .1.tmp или перенос .2 → .3 не удались, уборка своей копии не подтверждена.
            for failed in [
                Rule { op: "copy", name: SHIFT_TMP, code: 5, times: usize::MAX, after: 0 },
                Rule { op: "rename", name: GENS[1], code: 5, times: usize::MAX, after: 0 },
            ] {
                let case = format!("код {code}, отказ {} {}", failed.op, failed.name);
                let (fs, ring, _) = prepared();
                let old = mabc(&fs);
                let (mut v, _) = reopen(&fs, &ring).unwrap();
                v.fs.rules = vec![failed, stat_error_later(SHIFT_TMP, code)];
                assert!(matches!(v.save(), Err(VaultError::HistoryPending(_))), "{case}");
                assert!(v.fs.rules[1].times < usize::MAX, "{case}: проверка не отказала");
                assert!(mabc(&fs) == old, "{case}: файлы изменены");
                v.fs.rules.clear();
                v.save().unwrap();
                assert_history(&case, &fs, &ring, [&old[0], &old[1], &old[2]]);
            }
        }
    }
}
