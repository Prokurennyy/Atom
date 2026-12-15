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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// `None` — первый запуск: поисковик ещё не выбран, показываем приветствие.
    pub search_engine: Option<SearchEngine>,
}

impl Settings {
    /// Поисковик, которым пользуемся сейчас: выбранный или Google по умолчанию.
    pub fn engine(&self) -> SearchEngine {
        self.search_engine.unwrap_or_default()
    }

    pub fn is_first_run(&self) -> bool {
        self.search_engine.is_none()
    }

    pub fn path() -> PathBuf {
        let base = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("Atom").join("settings.json")
    }

    /// Читает настройки. Нет файла или он испорчен — настройки по умолчанию.
    pub fn load() -> Self {
        std::fs::read_to_string(Self::path())
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let path = Self::path();
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let text = serde_json::to_string_pretty(self).expect("настройки всегда сериализуются");
        std::fs::write(path, text)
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
    fn broken_file_gives_defaults() {
        let s: Settings = serde_json::from_str("{\"unknown\": 1}").unwrap();
        assert!(s.is_first_run());
    }
}
