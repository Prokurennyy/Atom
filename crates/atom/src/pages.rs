//! Внутренние страницы Atom (приветствие, стартовая) и скрипт, который работает на сайтах.
//!
//! Внутренние страницы отдаются по собственному протоколу `atom`. В WebView2 он
//! выглядит как адрес `https://atom.localhost/…`. Так у страниц есть настоящий адрес:
//! работают «назад», «вперёд» и «обновить», а Rust по адресу отправителя отличает
//! свои страницы от чужих сайтов.

use atom_core::settings::{SearchEngine, Settings};
use std::{
    borrow::Cow,
    sync::OnceLock,
    hash::{BuildHasher, Hasher},
    sync::RwLock,
};
use wry::http::{header, Request, Response, StatusCode};

/// Начало адреса всех внутренних страниц.
pub const ORIGIN: &str = "https://atom.localhost/";
pub const START_URL: &str = "https://atom.localhost/start";
pub const WELCOME_URL: &str = "https://atom.localhost/welcome";
pub const SETTINGS_URL: &str = "https://atom.localhost/settings";

/// С какими аргументами движка запущен этот Atom. Если настройки требуют других —
/// страница настроек предлагает перезапуск.
pub static STARTED_ARGS: OnceLock<String> = OnceLock::new();

pub fn restart_needed(settings: &Settings) -> bool {
    STARTED_ARGS.get().is_some_and(|started| *started != settings.browser_args())
}

const BAR_HTML: &str = include_str!("../ui/bar.html");
const WELCOME_HTML: &str = include_str!("../ui/welcome.html");
const START_HTML: &str = include_str!("../ui/start.html");
const SETTINGS_HTML: &str = include_str!("../ui/settings.html");
const MEMORY_HTML: &str = include_str!("../ui/memory.html");

/// Скрипт для каждой страницы (только главный кадр). Он ничего не делает, пока
/// не случится событие, поэтому на работу сайта не влияет (правило 2).
/// Отправляет только сигналы без данных: `!nav` — адрес сменился без перезагрузки
/// (YouTube, Gmail и другие одностраничные сайты), `!key|…` — горячая клавиша.
/// Адрес Rust берёт сам у движка, поэтому сайт не может подделать адресную строку.
pub const PAGE_SCRIPT: &str = r#"(() => {
  if (window.__atom) return;
  Object.defineProperty(window, '__atom', { value: true });
  const ping = (m) => { try { window.ipc.postMessage(m); } catch (_) {} };
  for (const name of ['pushState', 'replaceState']) {
    const original = history[name];
    history[name] = function (...args) { const r = original.apply(this, args); ping('!nav'); return r; };
  }
  addEventListener('popstate', () => ping('!nav'));
  addEventListener('hashchange', () => ping('!nav'));
  addEventListener('keydown', (e) => {
    const key = e.key.toLowerCase();
    let action = '';
    if ((e.ctrlKey && key === 'l') || (e.altKey && key === 'd') || key === 'f6') action = 'focus';
    else if (e.altKey && key === 'home') action = 'home';
    if (action) { e.preventDefault(); ping('!key|' + action); }
  }, true);
})();"#;

pub fn memory(token: &str, lang: &str) -> String {
    MEMORY_HTML.replace("__ATOM_TOKEN__", token).replace("__ATOM_LANG__", lang)
}

pub fn bar(token: &str, lang: &str) -> String {
    BAR_HTML.replace("__ATOM_TOKEN__", token).replace("__ATOM_LANG__", lang)
}

fn engine_id(engine: SearchEngine) -> &'static str {
    match engine {
        SearchEngine::Google => "google",
        SearchEngine::DuckDuckGo => "duckduckgo",
        SearchEngine::Bing => "bing",
    }
}

fn engine_name(engine: SearchEngine) -> &'static str {
    match engine {
        SearchEngine::Google => "Google",
        SearchEngine::DuckDuckGo => "DuckDuckGo",
        SearchEngine::Bing => "Bing",
    }
}

/// Отвечает на запросы `https://atom.localhost/…`.
pub fn serve(req: &Request<Vec<u8>>, token: &str, settings: &RwLock<Settings>) -> Response<Cow<'static, [u8]>> {
    let Ok(s) = settings.read().map(|s| s.clone()) else { return not_found() };
    let engine = s.engine();
    let body = match req.uri().path() {
        "/" | "/start" => START_HTML.replace("__ATOM_ENGINE__", engine_name(engine)),
        "/welcome" => WELCOME_HTML.to_string(),
        "/settings" => {
            let state = serde_json::json!({
                "engine": engine_id(engine),
                "language": if s.ui_language().is_empty() { "auto" } else { s.ui_language() },
                "auto_update": s.auto_update,
                "dark_sites": s.dark_mode(),
                "no_autoplay": s.no_autoplay,
                "reduce_motion": s.reduce_motion,
                "mem_counter": s.mem_counter,
                "restart_needed": restart_needed(&s),
                "version": crate::updater::VERSION,
            });
            SETTINGS_HTML.replace("__ATOM_STATE__", &state.to_string())
        }
        _ => return not_found(),
    };
    let body = body.replace("__ATOM_TOKEN__", token).replace("__ATOM_LANG__", s.ui_language());
    Response::builder()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        // Чужой сайт не может встроить наши страницы в рамку и подсунуть клик.
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header(header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'")
        .body(Cow::Owned(body.into_bytes()))
        .unwrap_or_else(|_| not_found())
}

fn not_found() -> Response<Cow<'static, [u8]>> {
    let mut res = Response::new(Cow::Borrowed(&b"not found"[..]));
    *res.status_mut() = StatusCode::NOT_FOUND;
    res
}

/// Адрес для адресной строки: внутренние страницы показываются пустой строкой.
pub fn display_url(url: &str) -> &str {
    if url.starts_with(ORIGIN) || url.starts_with("about:") {
        ""
    } else {
        url
    }
}

/// Случайный токен на один запуск: время + случайное зерно хешера из std.
pub fn new_token() -> String {
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default(),
    );
    let a = hasher.finish();
    hasher.write_u64(a);
    format!("{:016x}{:016x}", a, hasher.finish())
}
