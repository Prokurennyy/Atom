//! Внутренние страницы Atom и общие данные, которые они показывают.
//!
//! Страницы отдаются по собственному протоколу `atom`. В WebView2 он выглядит как
//! адрес `https://atom.localhost/…`. Так у страниц есть настоящий адрес: работают
//! «назад», «вперёд» и «обновить», а Rust по адресу отправителя отличает свои
//! страницы от чужих сайтов.

use atom_core::{
    bookmarks::Bookmarks,
    filters::Blocker,
    history::History,
    settings::{SearchEngine, Settings},
};
use serde::Serialize;
use std::{
    borrow::Cow,
    hash::{BuildHasher, Hasher},
    collections::HashSet,
    sync::{Arc, Mutex, OnceLock, RwLock},
};
use wry::http::{header, Request, Response, StatusCode};

/// Начало адреса всех внутренних страниц.
pub const ORIGIN: &str = "https://atom.localhost/";
pub const START_URL: &str = "https://atom.localhost/start";
pub const WELCOME_URL: &str = "https://atom.localhost/welcome";
pub const SETTINGS_URL: &str = "https://atom.localhost/settings";
pub const HISTORY_URL: &str = "https://atom.localhost/history";
pub const BOOKMARKS_URL: &str = "https://atom.localhost/bookmarks";
pub const DOWNLOADS_URL: &str = "https://atom.localhost/downloads";

const BAR_HTML: &str = include_str!("../ui/bar.html");
const WELCOME_HTML: &str = include_str!("../ui/welcome.html");
const START_HTML: &str = include_str!("../ui/start.html");
const SETTINGS_HTML: &str = include_str!("../ui/settings.html");
const MEMORY_HTML: &str = include_str!("../ui/memory.html");
const MENU_HTML: &str = include_str!("../ui/menu.html");
const SUGGEST_HTML: &str = include_str!("../ui/suggest.html");
const HISTORY_HTML: &str = include_str!("../ui/history.html");
const BOOKMARKS_HTML: &str = include_str!("../ui/bookmarks.html");
const DOWNLOADS_HTML: &str = include_str!("../ui/downloads.html");

/// Загрузка в списке «Загрузки».
#[derive(Debug, Clone, Serialize)]
pub struct Download {
    pub id: u64,
    pub url: String,
    pub path: String,
    pub name: String,
    /// `progress`, `done` или `failed`.
    pub state: &'static str,
    pub time: u64,
}

/// Данные, которые нужны и окну, и страницам (страницы отдаются из обработчика движка).
pub struct Shared {
    pub settings: RwLock<Settings>,
    pub history: Mutex<History>,
    pub bookmarks: Mutex<Bookmarks>,
    pub downloads: Mutex<Vec<Download>>,
    /// Движок блокировки рекламы. `None` — модуль выключен или списки ещё грузятся.
    pub blocker: RwLock<Option<Arc<Blocker>>>,
    /// Сайты, где HTTPS не открылся: на этот сеанс ходим туда по HTTP.
    pub http_ok: Mutex<HashSet<String>>,
}

impl Shared {
    pub fn settings(&self) -> Settings {
        self.settings.read().map(|s| s.clone()).unwrap_or_default()
    }
}

/// С какими аргументами движка запущен этот Atom. Если настройки требуют других —
/// страница настроек предлагает перезапуск.
pub static STARTED_ARGS: OnceLock<String> = OnceLock::new();

pub fn restart_needed(settings: &Settings) -> bool {
    STARTED_ARGS.get().is_some_and(|started| *started != settings.browser_args())
}

/// Скрипт для каждой страницы (только главный кадр). Он ничего не делает, пока
/// не случится событие, поэтому на работу сайта не влияет (правило 2).
/// Отправляет только сигналы без данных: `!nav` — адрес сменился без перезагрузки,
/// `!key|…` — горячая клавиша. Адрес Rust берёт сам у движка.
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
    const ctrl = e.ctrlKey && !e.altKey;
    let a = '';
    if ((ctrl && key === 'l') || (e.altKey && key === 'd') || key === 'f6') a = 'focus';
    else if (e.altKey && key === 'home') a = 'home';
    else if (ctrl && e.shiftKey && key === 't') a = 'reopen';
    else if (ctrl && key === 't') a = 'newtab';
    else if (ctrl && (key === 'w' || key === 'f4')) a = 'close';
    else if (ctrl && key === 'tab') a = e.shiftKey ? 'prev' : 'next';
    else if (ctrl && key === 'pagedown') a = 'next';
    else if (ctrl && key === 'pageup') a = 'prev';
    else if (ctrl && key === 'h') a = 'history';
    else if (ctrl && key === 'j') a = 'downloads';
    else if (ctrl && key === 'd') a = 'bookmark';
    else if (ctrl && e.shiftKey && key === 'o') a = 'bookmarks';
    else if (ctrl && key >= '1' && key <= '9') a = 'tab' + key;
    if (a) { e.preventDefault(); e.stopPropagation(); ping('!key|' + a); }
  }, true);
})();"#;

fn fill(html: &str, token: &str, lang: &str) -> String {
    html.replace("__ATOM_TOKEN__", token).replace("__ATOM_LANG__", lang)
}

pub fn bar(token: &str, lang: &str) -> String {
    fill(BAR_HTML, token, lang)
}

pub fn memory(token: &str, lang: &str) -> String {
    fill(MEMORY_HTML, token, lang)
}

pub fn menu(token: &str, lang: &str) -> String {
    fill(MENU_HTML, token, lang)
}

pub fn suggest(token: &str, lang: &str) -> String {
    fill(SUGGEST_HTML, token, lang)
}

/// JSON, безопасный для вставки внутрь `<script>`: заголовки сайтов не смогут
/// закрыть тег и подсунуть свой код во внутреннюю страницу.
pub fn script_json(value: &serde_json::Value) -> String {
    value.to_string().replace('<', "\\u003c").replace('>', "\\u003e").replace('&', "\\u0026")
}

pub fn engine_id(engine: SearchEngine) -> &'static str {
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
pub fn serve(req: &Request<Vec<u8>>, token: &str, shared: &Shared) -> Response<Cow<'static, [u8]>> {
    let s = shared.settings();
    let page = |html: &str, state: serde_json::Value| html.replace("__ATOM_STATE__", &script_json(&state));
    let body = match req.uri().path() {
        "/" | "/start" => {
            let tiles: Vec<_> = shared
                .bookmarks
                .lock()
                .map(|b| b.items().iter().rev().take(8).map(|b| serde_json::json!({"url": b.url, "title": b.title})).collect())
                .unwrap_or_default();
            page(START_HTML, serde_json::json!({ "engine": engine_name(s.engine()), "tiles": tiles }))
        }
        "/welcome" => WELCOME_HTML.to_string(),
        "/settings" => page(
            SETTINGS_HTML,
            serde_json::json!({
                "engine": engine_id(s.engine()),
                "language": if s.ui_language().is_empty() { "auto" } else { s.ui_language() },
                "startup": if s.restore_session() { "restore" } else { "new" },
                "auto_update": s.auto_update,
                "adblock": s.adblock,
                "adblock_allow": s.adblock_allow,
                "filters_updated": s.filters_updated,
                "clean_links": s.clean_links,
                "https_upgrade": s.https_upgrade,
                "cookie_banners": s.cookie_banners,
                "yt_ads": s.yt_ads,
                "yt_shorts": s.yt_shorts,
                "sponsorblock": s.sponsorblock,
                "click_to_load": s.click_to_load,
                "user_scripts": s.user_scripts,
                "dark_sites": s.dark_mode(),
                "no_autoplay": s.no_autoplay,
                "reduce_motion": s.reduce_motion,
                "mem_counter": s.mem_counter,
                "sleep_minutes": s.sleep_minutes.to_string(),
                "keep_audio_awake": s.keep_audio_awake,
                "keep_awake": s.keep_awake,
                "efficiency": s.efficiency,
                "sleep_on_low_memory": s.sleep_on_low_memory,
                "shared_processes": s.shared_processes,
                "save_passwords": s.save_passwords,
                "autofill": s.autofill,
                "history_days": s.history_days.to_string(),
                "restart_needed": restart_needed(&s),
                "version": crate::updater::VERSION,
            }),
        ),
        "/history" => {
            let visits: Vec<_> = shared
                .history
                .lock()
                .map(|h| {
                    h.recent(5000)
                        .into_iter()
                        .map(|v| serde_json::json!({"id": v.id, "url": v.url, "title": v.title, "time": v.time}))
                        .collect()
                })
                .unwrap_or_default();
            page(HISTORY_HTML, serde_json::json!({ "visits": visits }))
        }
        "/bookmarks" => {
            let items: Vec<_> = shared
                .bookmarks
                .lock()
                .map(|b| b.items().iter().rev().map(|b| serde_json::json!({"url": b.url, "title": b.title, "added": b.added})).collect())
                .unwrap_or_default();
            page(BOOKMARKS_HTML, serde_json::json!({ "items": items }))
        }
        "/downloads" => {
            let items = shared.downloads.lock().map(|d| serde_json::to_value(&*d).unwrap_or_default()).unwrap_or_default();
            page(DOWNLOADS_HTML, serde_json::json!({ "items": items }))
        }
        _ => return not_found(),
    };
    Response::builder()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        // Чужой сайт не может встроить наши страницы в рамку и подсунуть клик.
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header(header::CONTENT_SECURITY_POLICY, "frame-ancestors 'none'")
        .body(Cow::Owned(fill(&body, token, s.ui_language()).into_bytes()))
        .unwrap_or_else(|_| not_found())
}

fn not_found() -> Response<Cow<'static, [u8]>> {
    let mut res = Response::new(Cow::Borrowed(&b"not found"[..]));
    *res.status_mut() = StatusCode::NOT_FOUND;
    res
}

pub fn is_internal(url: &str) -> bool {
    url.starts_with(ORIGIN) || url.starts_with("about:")
}

/// Адрес для адресной строки: внутренние страницы показываются пустой строкой.
pub fn display_url(url: &str) -> &str {
    if is_internal(url) {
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
