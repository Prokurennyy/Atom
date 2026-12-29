//! Хранилище паролей Atom — ядро (Этап II, шаг 1).
//!
//! Что здесь есть: формат `vault.atv`, XChaCha20-Poly1305 и HKDF-SHA256, отдельный ключ
//! каждой записи (Д11), проверка nonce (Д16), запись поколениями с проверкой и
//! восстановлением (Д13, Д18), протокол ротации ключа (Д3).
//!
//! Чего здесь нет и не должно быть: DPAPI и любого Windows API, хранения ключей на диске,
//! мастер-пароля, интерфейса, импорта и экспорта, IPC. Ключи приходят снаружи через
//! [`KeyringStore`]; настоящую реализацию (DPAPI, `vault.key`, `vault.key.prev`) делает шаг 2.
//!
//! Ни один тип этого модуля не выводит секреты в `Debug` и в сообщения об ошибках.

pub mod crypto;
pub mod format;
pub mod store;

pub use crypto::{OsRandom, RandomSource};
pub use format::EntryId;
pub use store::{EntryMeta, FsOps, OpenReport, RotateReport, SaveReport, StdFs, Vault};

use std::fmt;
use zeroize::Zeroizing;

/// Ошибки хранилища. Не содержат ни паролей, ни логинов, ни ключей, ни путей с данными.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    /// Системный генератор случайных чисел вернул ошибку. Запасного источника нет (Д16).
    Rng,
    /// Нарушена структура файла или индекса; строка — что именно, без данных.
    Format(&'static str),
    /// Тег AEAD не сошёлся: чужой ключ, подмена или повреждение.
    Auth,
    /// В наборе ключей нет ключа этой эпохи. Это не повреждение (Д9): файлы не трогаются.
    KeyMissing(u32),
    /// Превышен предел размера или количества.
    Limit(&'static str),
    /// Ошибка файловой операции на шаге `step` (после повторов, если они положены).
    Io { step: &'static str, kind: std::io::ErrorKind, code: Option<i32> },
    /// Ошибка хранилища набора ключей.
    Keyring(&'static str),
    /// Нет записи с таким идентификатором.
    NotFound,
    /// Ни `vault.atv`, ни `.1`–`.3` не открылись. Ничего не удалено.
    NoReadableVault,
    /// Хранилище уже существует (при создании).
    AlreadyExists,
    /// Записанный файл не прошёл полную проверку после чтения обратно. Файл не принят.
    Verify(FileProblem),
    /// Ротация остановлена ДО удаления старых ключей: состояние файла `file` нельзя
    /// установить достоверно. Ключи и сам файл не тронуты; ротация остаётся незавершённой.
    RotationBlocked { file: &'static str, problem: FileProblem },
    /// Есть проверенный `vault.atv.tmp` новее `vault.atv`, но подготовить историю для его
    /// доведения не удалось. Запись запрещена, пока он не доведён: иначе он был бы потерян
    /// или `vault.atv` перезаписан без истории. Файлы не тронуты.
    PromotionPending,
    /// Сдвиг истории начат и не закончен либо состояние `vault.atv.1.tmp` неоднозначно
    /// (строка — причина). `vault.atv` не перезаписан; повтор продолжит с того же места.
    HistoryPending(&'static str),
    /// `KeyringStore::store` не смог установить, какой набор ключей теперь сохранён: прежний
    /// или новый. Экземпляр хранилища больше ничего не меняет и не пишет; нужно закрыть его и
    /// открыть заново. `step` — шаг, `code` — код ошибки ОС.
    KeyringUnsettled { step: &'static str, code: Option<i32> },
}

/// Что не так с файлом хранилища. Без данных.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileProblem {
    /// Заголовок не разбирается: обрезан, испорчен, неверная метка или версия.
    Header,
    /// Заголовок цел, но `vault_id` чужой (или повреждён).
    ForeignVault,
    /// Заголовок цел, но ключа его эпохи в наборе нет.
    UnknownEpoch(u32),
    /// Тег AEAD индекса не сошёлся.
    Auth,
    /// Расшифровано, но JSON, версия индекса, пределы или структура записей неверны.
    Index,
    /// Индекс верен, но пароль записи не открывается своим ключом записи.
    Secrets,
    /// Прочитанное не совпало с записанным, или поля заголовка не те, что ожидались.
    Mismatch,
    /// Файл цел, но ещё на старой эпохе (после ротации так быть не должно).
    StaleEpoch(u32),
}

impl fmt::Display for FileProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FileProblem::Header => write!(f, "заголовок не разбирается"),
            FileProblem::ForeignVault => write!(f, "чужой или повреждённый идентификатор хранилища"),
            FileProblem::UnknownEpoch(e) => write!(f, "нет ключа эпохи {e}"),
            FileProblem::Auth => write!(f, "тег AEAD не сошёлся"),
            FileProblem::Index => write!(f, "неверная структура индекса"),
            FileProblem::Secrets => write!(f, "пароль записи не открывается"),
            FileProblem::Mismatch => write!(f, "не совпало с записанным"),
            FileProblem::StaleEpoch(e) => write!(f, "файл на старой эпохе {e}"),
        }
    }
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VaultError::Rng => write!(f, "системный генератор случайных чисел недоступен"),
            VaultError::Format(what) => write!(f, "неверный формат: {what}"),
            VaultError::Auth => write!(f, "проверка целостности не пройдена"),
            VaultError::KeyMissing(e) => write!(f, "нет ключа эпохи {e}"),
            VaultError::Limit(what) => write!(f, "превышен предел: {what}"),
            VaultError::Io { step, kind, code } => write!(f, "ошибка файла на шаге «{step}»: {kind:?} ({code:?})"),
            VaultError::Keyring(what) => write!(f, "набор ключей: {what}"),
            VaultError::NotFound => write!(f, "запись не найдена"),
            VaultError::NoReadableVault => write!(f, "ни одна версия хранилища не открылась"),
            VaultError::AlreadyExists => write!(f, "хранилище уже существует"),
            VaultError::Verify(p) => write!(f, "записанный файл не прошёл проверку: {p}"),
            VaultError::PromotionPending => write!(f, "незавершённое сохранение ожидает доведения: история не подготовлена"),
            VaultError::HistoryPending(why) => write!(f, "сдвиг истории не завершён, vault.atv не перезаписан: {why}"),
            VaultError::KeyringUnsettled { step, code } => {
                write!(f, "состояние набора ключей не определено на шаге «{step}» ({code:?}): закройте хранилище и откройте заново")
            }
            VaultError::RotationBlocked { file, problem } => {
                write!(f, "ротация остановлена до удаления старых ключей: {file} — {problem}")
            }
        }
    }
}

impl std::error::Error for VaultError {}

/// Корневой ключ хранилища K одной эпохи (32 байта). Затирается при уничтожении.
#[derive(Clone)]
pub struct RootKey(Zeroizing<[u8; 32]>);

impl RootKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        RootKey(Zeroizing::new(bytes))
    }
    /// Новый случайный ключ из системного генератора. Ошибка генератора — ошибка операции.
    pub fn generate(rng: &mut dyn RandomSource) -> Result<Self, VaultError> {
        let mut k = Zeroizing::new([0u8; 32]);
        rng.fill(&mut k[..])?;
        Ok(RootKey(k))
    }
    /// Байты ключа. Только для реализаций [`KeyringStore`] (шифрование ключа при хранении).
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for RootKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RootKey(..)")
    }
}

/// Набор ключей хранилища: все эпохи, на которые могут ссылаться файлы, и признак
/// незавершённой ротации.
#[derive(Clone, Debug)]
pub struct Keyring {
    pub vault_id: [u8; 16],
    /// (эпоха, ключ). Эпохи уникальны.
    pub keys: Vec<(u32, RootKey)>,
    /// Эпоха, на которую идёт ротация, или 0.
    pub rotating: u32,
}

impl Keyring {
    pub fn key(&self, epoch: u32) -> Option<&RootKey> {
        self.keys.iter().find(|(e, _)| *e == epoch).map(|(_, k)| k)
    }
    pub fn max_epoch(&self) -> u32 {
        self.keys.iter().map(|(e, _)| *e).max().unwrap_or(0)
    }
}

/// Контракт между ядром и хранилищем набора ключей.
///
/// Ядро полагается на четыре свойства, и их обязана обеспечить реализация:
///
/// 1. **Долговечность до возврата.** `store` возвращает `Ok`, только когда новый набор
///    записан так, что переживёт аварийное завершение процесса и (насколько это вообще
///    возможно на данной файловой системе) отключение питания.
/// 2. **Всё или ничего.** После любого сбоя `load` возвращает либо прежний, либо новый
///    набор целиком — никогда смесь. Если это невозможно гарантировать одним файлом,
///    реализация хранит предыдущую версию и выбирает ту, что читается целиком (Д18, п. 1).
/// 3. **Ничего не теряется молча.** Ошибка чтения — ошибка `load`, а не пустой набор.
///    `Ok(None)` значит только «набора ещё нет».
/// 4. **Ошибка `store` однозначна.** [`VaultError::KeyringUnsettled`] — сохранён мог быть и
///    прежний, и новый набор. Любая другая ошибка — гарантированно действует прежний. После
///    `KeyringUnsettled` ядро к этому экземпляру `KeyringStore` больше не обращается: какой
///    набор действует, покажет `load` при новом открытии.
///
/// На этих свойствах держится ротация (Д3): новый ключ сохраняется через `store` до того,
/// как им зашифрован хоть один файл, а старый убирается только после того, как ни один
/// файл на него не ссылается.
///
/// Производственная реализация (DPAPI, `vault.key`, `vault.key.prev`) — шаг 2. В этом шаге
/// есть только тестовая реализация в памяти; она не даёт никакой надёжности хранения.
pub trait KeyringStore {
    fn load(&mut self) -> Result<Option<Keyring>, VaultError>;
    fn store(&mut self, ring: &Keyring) -> Result<(), VaultError>;
}

/// Тестовые реализации. Только для тестов: никакой защиты и долговечности.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// Набор ключей в памяти. Состояние общее (Rc), чтобы «перезапуск» видел то же самое.
    /// `fail_store_at = Some(n)` — n-й вызов `store` (с нуля) завершается ошибкой без записи;
    /// `crash_after_store_at = Some(n)` — n-й вызов записывает новый набор, но сообщает
    /// `KeyringUnsettled` (сбой сразу после долговечной записи);
    /// `unsettled_store_at = Some(n)` — n-й вызов сообщает то же, но действует прежний набор.
    /// `calls` — сколько раз обращались именно к этому экземпляру.
    #[derive(Clone, Default)]
    pub struct MemKeyring {
        pub saved: Rc<RefCell<Option<Keyring>>>,
        pub stores: Rc<RefCell<usize>>,
        pub fail_store_at: Option<usize>,
        pub crash_after_store_at: Option<usize>,
        pub unsettled_store_at: Option<usize>,
        pub calls: usize,
    }

    impl KeyringStore for MemKeyring {
        fn load(&mut self) -> Result<Option<Keyring>, VaultError> {
            self.calls += 1;
            Ok(self.saved.borrow().clone())
        }
        fn store(&mut self, ring: &Keyring) -> Result<(), VaultError> {
            self.calls += 1;
            let n = {
                let mut s = self.stores.borrow_mut();
                *s += 1;
                *s - 1
            };
            if self.fail_store_at == Some(n) {
                return Err(VaultError::Keyring("тестовый отказ записи"));
            }
            if self.unsettled_store_at == Some(n) {
                return Err(VaultError::KeyringUnsettled { step: "тест: запись не подтверждена", code: Some(1117) });
            }
            *self.saved.borrow_mut() = Some(ring.clone());
            if self.crash_after_store_at == Some(n) {
                return Err(VaultError::KeyringUnsettled { step: "тест: сбой после записи", code: Some(1117) });
            }
            Ok(())
        }
    }
}
