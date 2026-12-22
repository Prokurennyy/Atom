//! Настройки Atom: хранятся в `%LOCALAPPDATA%\Atom\settings.json`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Поисковая система для запросов из адресной строки.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SearchEngine {
    #[default]
    Google,
    DuckDuckGo,
    Bing,
}

impl SearchEngine {
    /// Адрес страницы результатов; запрос дописывается в конец уже закодированным.
    pub fn query_prefix(self) -> &'static str {
        match self {
            SearchEngine::Google => "https://www.google.com/search?q=",
            SearchEngine::DuckDuckGo => "https://duckduckgo.com/?q=",
            SearchEngine::Bing => "https://www.bing.com/search?q=",
        }
    }

    /// Разбирает имя из интерфейса: `google`, `duckduckgo`, `bing`.
    pub fn from_id(id: &str) -> Option<Self> {
        match id.trim().to_ascii_lowercase().as_str() {
            "google" => Some(SearchEngine::Google),
            "duckduckgo" | "ddg" => Some(SearchEngine::DuckDuckGo),
            "bing" => Some(SearchEngine::Bing),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// `None` — первый запуск: поисковик ещё не выбран, показываем приветствие.
    pub search_engine: Option<SearchEngine>,
    /// Язык интерфейса: `ru`, `uk`, `en`. `None` — как в Windows.
    pub language: Option<String>,
    /// Тёмные сайты: `off`, `native` (где есть своя тёмная тема), `all` (перекраска движком).
    pub dark_sites: String,
    /// Эконом-режим: видео и звук только после нажатия.
    pub no_autoplay: bool,
    /// Эконом-режим: просить сайты убрать анимации.
    pub reduce_motion: bool,
    /// Счётчик памяти на панели (опрос раз в 5 секунд, только при открытом окне).
    pub mem_counter: bool,
    /// Через сколько минут фоновая вкладка выгружается полностью. 0 — никогда.
    pub sleep_minutes: u32,
    /// Не усыплять вкладки, которые играют звук.
    pub keep_audio_awake: bool,
    /// Через сколько секунд замораживать фоновую вкладку: 30, 60, 300 (по умолчанию), 900.
    pub freeze_seconds: u32,
    /// Эксперимент: память по каждой вкладке в окне памяти (выключено по умолчанию).
    pub mem_per_tab: bool,
    /// Сайты, которые никогда не усыпляются и не замораживаются (мессенджеры, почта).
    pub keep_awake: Vec<String>,
    /// Режим эффективности Windows (EcoQoS) для свёрнутого Atom и замороженных вкладок.
    pub efficiency: bool,
    /// Усыплять фоновые вкладки сразу, когда Windows не хватает памяти.
    pub sleep_on_low_memory: bool,
    /// Вкладки делят процессы страниц: меньше памяти, слабее изоляция сайтов.
    pub shared_processes: bool,
    /// При запуске: `restore` — вкладки прошлого сеанса, `new` — новая вкладка.
    pub startup: String,
    /// Сколько дней хранить историю. 0 — всегда.
    pub history_days: u32,
    /// Спрашивать, куда сохранять каждый файл (окно Windows «Сохранить как»).
    pub ask_save_path: bool,
    /// Подтверждение перед сохранением программ и скриптов (.exe, .msi, .bat…).
    pub confirm_programs: bool,
    /// Предлагать сохранять пароли (встроенный менеджер паролей движка).
    pub save_passwords: bool,
    /// Автозаполнение форм (адреса, имена).
    pub autofill: bool,
    /// Модуль: блокировка рекламы и трекеров.
    pub adblock: bool,
    /// Сайты, где блокировка выключена кнопкой-щитом («Починить страницу»).
    pub adblock_allow: Vec<String>,
    /// Когда последний раз скачивали списки фильтров (секунды Unix).
    pub filters_updated: u64,
    /// Модуль: убирать следящие параметры из ссылок (utm_*, fbclid…).
    pub clean_links: bool,
    /// Модуль: открывать сайты по HTTPS, если он есть.
    pub https_upgrade: bool,
    /// Модуль: отклонять и прятать баннеры cookie.
    pub cookie_banners: bool,
    /// Модуль YouTube: пропуск рекламы в видео.
    pub yt_ads: bool,
    /// Модуль YouTube: спрятать Shorts.
    pub yt_shorts: bool,
    /// Модуль YouTube: SponsorBlock — пропуск спонсорских вставок.
    pub sponsorblock: bool,
    /// Модуль: встроенные видео и посты соцсетей грузятся по клику.
    pub click_to_load: bool,
    /// Модуль: свои скрипты из папки `scripts`.
    pub user_scripts: bool,
    /// Проверять обновления при запуске (не чаще раза в сутки).
    pub auto_update: bool,
    /// Когда последний раз проверяли обновления (секунды Unix).
    pub last_update_check: u64,
}

/// Мессенджеры: в фоне должны получать сообщения, поэтому по умолчанию не засыпают.
pub const DEFAULT_KEEP_AWAKE: &[&str] =
    &["discord.com", "web.telegram.org", "web.whatsapp.com", "app.slack.com", "messenger.com", "teams.microsoft.com", "teams.live.com"];

impl Default for Settings {
    fn default() -> Self {
        Settings {
            search_engine: None,
            language: None,
            dark_sites: "native".into(),
            no_autoplay: true,
            reduce_motion: false,
            mem_counter: true,
            sleep_minutes: 5,
            keep_audio_awake: true,
            freeze_seconds: crate::sleep::FREEZE_DEFAULT_SECS,
            mem_per_tab: false,
            keep_awake: DEFAULT_KEEP_AWAKE.iter().map(|s| s.to_string()).collect(),
            efficiency: true,
            sleep_on_low_memory: true,
            shared_processes: false,
            startup: "restore".into(),
            history_days: 90,
            ask_save_path: true,
            confirm_programs: true,
            save_passwords: true,
            autofill: true,
            adblock: true,
            adblock_allow: Vec::new(),
            filters_updated: 0,
            clean_links: true,
            https_upgrade: true,
            cookie_banners: true,
            yt_ads: true,
            yt_shorts: false,
            sponsorblock: true,
            click_to_load: false,
            user_scripts: false,
            auto_update: true,
            last_update_check: 0,
        }
    }
}

impl Settings {
    /// Поисковик, которым пользуемся сейчас: выбранный или Google по умолчанию.
    pub fn engine(&self) -> SearchEngine {
        self.search_engine.unwrap_or_default()
    }

    /// Язык для страниц Atom: выбранный или пустая строка (тогда — язык Windows).
    pub fn ui_language(&self) -> &str {
        match self.language.as_deref() {
            Some(l @ ("ru" | "uk" | "en")) => l,
            _ => "",
        }
    }

    /// Не усыплять ли страницу с этим адресом: сайт из списка или его поддомен.
    pub fn keeps_awake(&self, url: &str) -> bool {
        if !url.starts_with("http") {
            return false;
        }
        let host = crate::filters::host(url);
        self.keep_awake.iter().any(|s| host == *s || host.ends_with(&format!(".{s}")))
    }

    /// Выключена ли блокировка на этом сайте (хост без `www.`).
    pub fn adblock_allowed(&self, host: &str) -> bool {
        self.adblock_allow.iter().any(|h| h == host)
    }

    pub fn restore_session(&self) -> bool {
        self.startup != "new"
    }

    /// Режим тёмных сайтов с проверкой значения.
    pub fn dark_mode(&self) -> &str {
        match self.dark_sites.as_str() {
            m @ ("off" | "all") => m,
            _ => "native",
        }
    }

    /// Аргументы запуска движка WebView2. Меняются только перезапуском Atom.
    /// Первая строка — то, что wry передаёт по умолчанию: её нужно сохранить.
    pub fn browser_args(&self) -> String {
        // msSmartScreenProtection здесь нет намеренно: SmartScreen движка проверяет
        // загрузки и сайты по базе Microsoft. Выключать его Atom не должен (аудит S1).
        let mut args = String::from("--disable-features=msWebOOUI,msPdfOOUI");
        if self.no_autoplay {
            args.push_str(" --autoplay-policy=user-gesture-required");
        }
        if self.reduce_motion {
            args.push_str(" --force-prefers-reduced-motion");
        }
        if self.dark_mode() == "all" {
            args.push_str(" --enable-features=WebContentsForceDark");
        }
        if self.shared_processes {
            // Только мягкий предел числа процессов. Изоляция сайтов остаётся: Chromium
            // ради неё превысит предел, а не сложит разные сайты в один процесс (аудит S3).
            args.push_str(" --renderer-process-limit=4");
        }
        args
    }

    pub fn is_first_run(&self) -> bool {
        self.search_engine.is_none()
    }

    /// Папка данных Atom: `%LOCALAPPDATA%\Atom`. Никогда не папка с exe —
    /// туда может не быть прав на запись (например, Program Files).
    pub fn dir() -> PathBuf {
        // Другая папка данных — для замеров atom-bench с чистым профилем.
        if let Some(dir) = std::env::var_os("ATOM_DATA_DIR").filter(|d| !d.is_empty()) {
            return PathBuf::from(dir);
        }
        std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("APPDATA")).map(PathBuf::from).unwrap_or_else(std::env::temp_dir).join("Atom")
    }

    pub fn path() -> PathBuf {
        Self::dir().join("settings.json")
    }

    /// Читает настройки. Нет файла или он испорчен — настройки по умолчанию.
    pub fn load() -> Self {
        std::fs::read_to_string(Self::path()).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
    }

    /// Сохраняет атомарно: пишем во временный файл и подменяем. Если Atom упадёт
    /// посреди записи, старые настройки останутся целыми.
    pub fn save(&self) -> std::io::Result<()> {
        self.save_to(&Self::path())
    }

    pub fn save_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let text = serde_json::to_string_pretty(self).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_run_until_engine_chosen() {
        let mut s = Settings::default();
        assert!(s.is_first_run());
        assert_eq!(s.engine(), SearchEngine::Google);
        s.search_engine = Some(SearchEngine::Bing);
        assert!(!s.is_first_run());
    }

    #[test]
    fn engine_ids_round_trip() {
        for e in [SearchEngine::Google, SearchEngine::DuckDuckGo, SearchEngine::Bing] {
            let json = serde_json::to_string(&e).unwrap();
            let id = json.trim_matches('"');
            assert_eq!(SearchEngine::from_id(id), Some(e));
        }
        assert_eq!(SearchEngine::from_id("yandex"), None);
    }

    #[test]
    fn save_is_atomic_and_round_trips() {
        let dir = std::env::temp_dir().join(format!("atom-test-{}", std::process::id()));
        let path = dir.join("settings.json");
        let s = Settings { search_engine: Some(SearchEngine::DuckDuckGo), ..Settings::default() };
        s.save_to(&path).unwrap();
        s.save_to(&path).unwrap(); // перезапись поверх существующего файла
        assert!(!path.with_extension("json.tmp").exists());
        let back: Settings = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(back.search_engine, Some(SearchEngine::DuckDuckGo));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn browser_args_follow_settings() {
        let mut s = Settings::default();
        let a = s.browser_args();
        assert!(a.starts_with("--disable-features=msWebOOUI"));
        assert!(a.contains("--autoplay-policy=user-gesture-required"));
        assert!(!a.contains("reduced-motion") && !a.contains("ForceDark"));
        s.no_autoplay = false;
        s.reduce_motion = true;
        s.dark_sites = "all".into();
        let a = s.browser_args();
        assert!(!a.contains("autoplay"));
        assert!(a.contains("--force-prefers-reduced-motion") && a.contains("WebContentsForceDark"));
        s.dark_sites = "garbage".into();
        assert_eq!(s.dark_mode(), "native");
    }

    #[test]
    fn broken_file_gives_defaults() {
        let s: Settings = serde_json::from_str("{\"unknown\": 1}").unwrap();
        assert!(s.is_first_run());
        // Старый файл настроек без новых полей: автообновление включено по умолчанию.
        let old: Settings = serde_json::from_str("{\"search_engine\": \"google\"}").unwrap();
        assert!(old.auto_update);
        assert_eq!(old.last_update_check, 0);
    }

    #[test]
    fn messengers_stay_awake() {
        let s = Settings::default();
        assert!(s.keeps_awake("https://discord.com/channels/1/2"));
        assert!(s.keeps_awake("https://ptb.discord.com/app"));
        assert!(!s.keeps_awake("https://notdiscord.com/"));
        assert!(!s.keeps_awake("https://www.youtube.com/"));
    }

    /// Регрессия аудита S1 и S3: защита движка не выключается ни при каких настройках.
    #[test]
    fn engine_protection_never_disabled() {
        let mut s = Settings::default();
        let variants: [&dyn Fn(&mut Settings); 4] = [
            &|_| {},
            &|s| s.shared_processes = true,
            &|s| s.dark_sites = "all".into(),
            &|s| {
                s.no_autoplay = false;
                s.reduce_motion = true;
            },
        ];
        for v in variants {
            v(&mut s);
            let a = s.browser_args();
            assert!(!a.contains("msSmartScreenProtection"), "SmartScreen выключен: {a}");
            assert!(!a.contains("site-isolation"), "изоляция сайтов ослаблена: {a}");
            assert!(!a.contains("--no-sandbox") && !a.contains("ignore-certificate"), "{a}");
        }
        s.shared_processes = true;
        assert!(s.browser_args().contains("--renderer-process-limit=4"));
    }
}
