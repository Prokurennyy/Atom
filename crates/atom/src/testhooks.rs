//! Проверочные режимы для автотестов на сервере (CI).
//!
//! Включаются только вместе: `ATOM_TEST=…` и отдельная папка данных `ATOM_DATA_DIR`.
//! В обычном Atom (папка `%LOCALAPPDATA%\Atom`) ни один режим не работает.
//!
//! - `extinfo-storm` — частые запросы списка процессов движка (`GetProcessExtendedInfos`)
//!   сразу после запуска, как в сбое alpha.10; `noframes` — те же запросы без обхода кадров.
//! - `memory-stress` — окно памяти открывается и закрывается 50 раз, пока открываются 10 вкладок.
//! - `crash-at-start` — аварийное завершение через секунду после запуска (проверка безопасного режима).
//! - `ipc-spam` — ничего не включает в Atom: страница со спамом IPC открывается адресом.
//! - `autosave-off` — движку выключается автосохранение паролей (`IsPasswordAutosaveEnabled`)
//!   для проверки, что ранее сохранённые пароли подставляются и без него (шаг 0b).
//!   Настройки не меняются и не сохраняются; работает только в отдельной папке данных.

use std::sync::OnceLock;

#[derive(Default, Debug)]
pub struct Hooks {
    pub active: bool,
    pub extinfo_storm: bool,
    /// Уровень обхода кадров в `extinfo-storm`: `walk0`…`walk3` (по умолчанию 3).
    pub storm_walk: u8,
    pub memory_stress: bool,
    pub crash_at_start: bool,
    /// Адреса для новых вкладок в `memory-stress` (`ATOM_TEST_URL`, иначе about:blank).
    pub url: String,
    /// Ответ в окне подтверждения программы через 1,5 с: `confirm-save` / `confirm-cancel`.
    pub confirm: Option<bool>,
    /// Ответ в окне разрешения через 1,5 с, с «Запомнить»: `perm-allow` / `perm-deny`.
    pub perm: Option<bool>,
    /// Проверка набора в адресной строке: фокус на 6-й секунде, фоновая вкладка во время набора.
    pub typing: bool,
    /// `autosave-off`: автосохранение паролей движка выключено на время проверки.
    pub autosave_off: bool,
}

pub fn get() -> &'static Hooks {
    static HOOKS: OnceLock<Hooks> = OnceLock::new();
    HOOKS.get_or_init(|| {
        let test = std::env::var("ATOM_TEST").unwrap_or_default();
        let profile = std::env::var_os("ATOM_DATA_DIR").is_some_and(|d| !d.is_empty());
        if test.is_empty() || !profile {
            return Hooks::default();
        }
        let has = |name: &str| test.split(',').any(|p| p.trim() == name);
        Hooks {
            active: true,
            extinfo_storm: has("extinfo-storm"),
            storm_walk: (0..=3u8).find(|n| has(&format!("walk{n}"))).unwrap_or(if has("noframes") { 0 } else { 3 }),
            memory_stress: has("memory-stress"),
            crash_at_start: has("crash-at-start"),
            url: std::env::var("ATOM_TEST_URL").unwrap_or_else(|_| "about:blank".into()),
            typing: has("typing"),
            autosave_off: has("autosave-off"),
            perm: if has("perm-allow") {
                Some(true)
            } else if has("perm-deny") {
                Some(false)
            } else {
                None
            },
            confirm: if has("confirm-save") {
                Some(true)
            } else if has("confirm-cancel") {
                Some(false)
            } else {
                None
            },
        }
    })
}

/// Журнал событий для проверок на сервере: `test.log` в папке данных. В обычном Atom — ничего.
pub fn log(line: &str) {
    if !get().active {
        return;
    }
    let Some(dir) = std::env::var_os("ATOM_DATA_DIR") else { return };
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(std::path::Path::new(&dir).join("test.log")) {
        let _ = writeln!(f, "{line}");
    }
}
