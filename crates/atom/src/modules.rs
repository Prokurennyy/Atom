//! Модули: встроенные функции, которые включаются и выключаются в настройках.
//!
//! Правило 4: выключенный модуль не оставляет следа. Скрипт для страниц собирается
//! только из включённых модулей; если все выключены — скрипта нет вовсе.
//! Блокировка рекламы при выключении снимает перехват запросов с движка.

use atom_core::{
    filters::{self, Blocker},
    settings::Settings,
    store,
};
use std::{path::PathBuf, sync::Arc};

/// Общая часть: помощники для модулей. Работает и во вложенных рамках.
const PRELUDE: &str = r#"
  if (window.__atomMods) return;
  try { Object.defineProperty(window, '__atomMods', { value: true }); } catch (_) { return; }
  const TOP = window.top === window;
  const YT = /(^|\.)youtube\.com$/.test(location.hostname);
  const ping = (m) => { try { window.ipc.postMessage(m); } catch (_) {} };
  const css = (t) => {
    const put = () => { const s = document.createElement('style'); s.textContent = t; document.documentElement.appendChild(s); };
    if (document.documentElement) put();
    else { const mo = new MutationObserver(() => { if (document.documentElement) { mo.disconnect(); put(); } }); mo.observe(document, { childList: true }); }
  };
  const ready = (f) => (document.readyState === 'loading' ? document.addEventListener('DOMContentLoaded', f, { once: true }) : f());
"#;

/// Блокировка: просим у Atom CSS для этого сайта, после загрузки — по общим правилам.
const ADBLOCK: &str = r#"
  if (TOP && /^https?:$/.test(location.protocol)) {
    Object.defineProperty(window, '__atomAddCss', { value: css });
    ping('!css');
    ready(() => setTimeout(() => {
      const cls = new Set(), ids = new Set();
      for (const el of document.querySelectorAll('[class],[id]')) {
        if (el.id && ids.size < 3000) ids.add(el.id);
        if (cls.size < 3000) for (const c of el.classList) cls.add(c);
        if (cls.size >= 3000 && ids.size >= 3000) break;
      }
      ping('!cls|' + [...cls].join(' ') + '|' + [...ids].join(' '));
    }, 50));
  }
"#;

/// Баннеры cookie: нажать «Отклонить» у известных систем согласия, остальное спрятать.
const COOKIES: &str = r#"
  css('#onetrust-banner-sdk,#onetrust-consent-sdk,.onetrust-pc-dark-filter,#CybotCookiebotDialog,#CybotCookiebotDialogBodyUnderlay,#didomi-host,.qc-cmp2-container,#qc-cmp2-container,#cookie-notice,#cookie-law-info-bar,.cky-consent-container,.cky-overlay,.cc-window,.cmplz-cookiebanner,#iubenda-cs-banner,.osano-cm-window,#truste-consent-track,#usercentrics-root,#BorlabsCookieBox,.fc-consent-root,#cmpbox,#cmpbox2,#gdpr-cookie-message,#cookie-banner,.cookie-banner{display:none!important}'
    + 'html.sp-message-open,body.didomi-popup-open,body.qc-cmp-showing,body.fc-consent-root-open{overflow:auto!important;position:static!important}');
  const REJECT = ['#onetrust-reject-all-handler', '#CybotCookiebotDialogBodyButtonDecline', '#didomi-notice-disagree-button',
    '.qc-cmp2-summary-buttons button[mode="secondary"]', '.cmplz-deny', '#cn-refuse-cookie', '.cky-btn-reject', '.iubenda-cs-reject-btn',
    '.osano-cm-denyAll', '[data-tid="banner-decline"]', '.sp_choice_type_REJECT_ALL', '.fc-cta-do-not-consent',
    'form[action*="consent."]:has(input[name="set_eom"][value="true"]) button'].join(',');
  let tries = 0;
  const reject = () => { const b = document.querySelector(REJECT); if (b) b.click(); else if (++tries < 10) setTimeout(reject, 700); };
  ready(reject);
"#;

/// YouTube: реклама в видео проматывается без звука, кнопка «Пропустить» нажимается сама.
const YT_ADS: &str = r#"
  if (TOP && YT) {
    css('#masthead-ad,ytd-ad-slot-renderer,ytd-in-feed-ad-layout-renderer,ytd-banner-promo-renderer,ytd-statement-banner-renderer,#player-ads,.ytp-ad-overlay-container,ytd-promoted-sparkles-web-renderer,ytd-rich-item-renderer:has(ytd-ad-slot-renderer),ytd-engagement-panel-section-list-renderer[target-id="engagement-panel-ads"]{display:none!important}');
    document.addEventListener('timeupdate', (e) => {
      const v = e.target;
      if (!(v instanceof HTMLVideoElement)) return;
      if (v.closest('.ad-showing')) {
        if (!v.__atomAd) { v.__atomAd = { muted: v.muted, rate: v.playbackRate }; }
        v.muted = true;
        if (v.playbackRate < 16) v.playbackRate = 16;
        const b = document.querySelector('.ytp-skip-ad-button,.ytp-ad-skip-button,.ytp-ad-skip-button-modern');
        if (b) b.click();
      } else if (v.__atomAd) {
        v.muted = v.__atomAd.muted; v.playbackRate = v.__atomAd.rate; v.__atomAd = null;
      }
    }, true);
  }
"#;

/// YouTube: спрятать Shorts в лентах и в меню.
const YT_SHORTS: &str = r#"
  if (TOP && YT) css('ytd-reel-shelf-renderer,ytd-rich-shelf-renderer[is-shorts],ytd-rich-section-renderer:has(ytd-rich-shelf-renderer[is-shorts]),ytd-guide-entry-renderer:has(a[href="/shorts"]),ytd-guide-entry-renderer:has(a[title="Shorts"]),ytd-mini-guide-entry-renderer:has(a[href="/shorts"]),ytd-mini-guide-entry-renderer[aria-label="Shorts"],ytd-video-renderer:has(a[href^="/shorts/"]),ytd-grid-video-renderer:has(a[href^="/shorts/"]),ytd-rich-item-renderer:has(a[href^="/shorts/"]),grid-shelf-view-model:has(a[href^="/shorts/"]){display:none!important}');
"#;

/// SponsorBlock: отрезки спонсорских вставок из открытой базы sponsor.ajay.app.
/// Запрос анонимный: отправляются только первые 4 знака хеша ролика.
const SPONSORBLOCK: &str = r#"
  if (TOP && YT) {
    let vid = '', segs = [];
    const load = async (id) => {
      segs = [];
      try {
        const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(id));
        const pre = [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 4);
        const r = await fetch('https://sponsor.ajay.app/api/skipSegments/' + pre + '?categories=' + encodeURIComponent('["sponsor","selfpromo","interaction"]'), { credentials: 'omit' });
        if (!r.ok) return;
        const v = (await r.json()).find((x) => x.videoID === id);
        if (vid === id && v) segs = v.segments.filter((s) => s.actionType === 'skip').map((s) => s.segment);
      } catch (_) {}
    };
    const check = () => { const id = new URLSearchParams(location.search).get('v') || ''; if (id !== vid) { vid = id; segs = []; if (id) load(id); } };
    addEventListener('yt-navigate-finish', check);
    ready(check);
    document.addEventListener('timeupdate', (e) => {
      const v = e.target;
      if (!segs.length || !(v instanceof HTMLVideoElement) || v.closest('.ad-showing')) return;
      for (const [a, b] of segs) if (v.currentTime >= a && v.currentTime < b - 0.5) { v.currentTime = b; break; }
    }, true);
  }
"#;

/// Встроенные видео и посты соцсетей не грузятся, пока не нажмёшь.
const CLICK_TO_LOAD: &str = r#"
  {
    const EMBED = /^https?:\/\/(?:www\.)?(?:youtube\.com\/embed|youtube-nocookie\.com\/embed|player\.vimeo\.com|platform\.twitter\.com|syndication\.twitter\.com|facebook\.com\/plugins|instagram\.com\/[^?#]*embed|tiktok\.com\/embed|vk\.com\/video_ext|vkvideo\.ru\/video_ext|rutube\.ru\/play\/embed|open\.spotify\.com\/embed|w\.soundcloud\.com\/player|dailymotion\.com\/embed|embed\.reddit\.com|player\.twitch\.tv|clips\.twitch\.tv\/embed)/i;
    const dim = (f, a, d) => { const v = f.getAttribute(a) || f.style[a]; return v ? (/^\d+$/.test(v) ? v + 'px' : v) : d; };
    const hold = (f) => {
      const src = f.getAttribute('src') || '';
      if (f.__atomOk || !EMBED.test(src)) return;
      let host = '';
      try { host = new URL(src, location.href).hostname.replace(/^www\./, ''); } catch (_) { return; }
      const ph = document.createElement('button');
      ph.type = 'button';
      ph.className = f.className;
      ph.textContent = '▶  ' + LOAD + ': ' + host;
      ph.style.cssText = f.style.cssText + ';display:flex!important;align-items:center;justify-content:center;box-sizing:border-box;'
        + 'width:' + dim(f, 'width', '100%') + ';height:' + dim(f, 'height', '315px') + ';max-width:100%;min-height:120px;'
        + 'background:#111!important;color:#eee!important;border:1px solid #333!important;border-radius:12px;font:500 14px system-ui,sans-serif;cursor:pointer';
      ph.addEventListener('click', (e) => { e.preventDefault(); f.__atomOk = true; ph.replaceWith(f); });
      f.replaceWith(ph);
    };
    const scan = (n) => { if (n.tagName === 'IFRAME') hold(n); else if (n.getElementsByTagName) for (const f of [...n.getElementsByTagName('iframe')]) hold(f); };
    new MutationObserver((ms) => {
      for (const m of ms) {
        if (m.type === 'attributes') { if (m.target.tagName === 'IFRAME') hold(m.target); }
        else for (const n of m.addedNodes) if (n.nodeType === 1) scan(n);
      }
    }).observe(document, { childList: true, subtree: true, attributes: true, attributeFilter: ['src'] });
  }
"#;

/// Сопоставление адреса со своими шаблонами `// @match` (звёздочка — что угодно).
const USER_MATCH: &str = r#"
  const __atomMatch = (patterns) => !patterns.length || patterns.some((p) =>
    new RegExp('^' + p.split('*').map((s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('.*') + '$').test(location.href));
"#;

/// Скрипт для страниц из включённых модулей. Пустая строка — модулей нет.
pub fn page_script(s: &Settings, lang: &str, user_scripts: &str) -> String {
    let mut body = String::new();
    if s.adblock {
        body.push_str(ADBLOCK);
    }
    if s.cookie_banners {
        body.push_str(COOKIES);
    }
    if s.yt_ads {
        body.push_str(YT_ADS);
    }
    if s.yt_shorts {
        body.push_str(YT_SHORTS);
    }
    if s.sponsorblock {
        body.push_str(SPONSORBLOCK);
    }
    if s.click_to_load {
        let load = match lang {
            "uk" => "Завантажити",
            "en" => "Load",
            "ru" => "Загрузить",
            _ => "",
        };
        let load = if load.is_empty() {
            "(navigator.language || '').startsWith('uk') ? 'Завантажити' : (navigator.language || '').startsWith('ru') ? 'Загрузить' : 'Load'".to_string()
        } else {
            format!("'{load}'")
        };
        body.push_str(&format!("\n  const LOAD = {load};"));
        body.push_str(CLICK_TO_LOAD);
    }
    if s.user_scripts && !user_scripts.is_empty() {
        body.push_str(USER_MATCH);
        body.push_str(user_scripts);
    }
    if body.is_empty() {
        return String::new();
    }
    format!("(() => {{{PRELUDE}{body}\n}})();")
}

/// Папка своих скриптов: `%LOCALAPPDATA%\Atom\scripts`.
pub fn scripts_dir() -> PathBuf {
    Settings::dir().join("scripts")
}

const SCRIPTS_README: &str = "// Пример своего скрипта для Atom. Файлы *.js из этой папки запускаются на страницах,\n\
// если в Настройках → Модули включены «Свои скрипты». После правки нажми там «Перечитать».\n\
//\n\
// @match https://example.com/*      — на каких адресах запускать (можно несколько строк; без @match — везде)\n\
// @all-frames                        — запускать и во вложенных рамках (по умолчанию только в самой странице)\n\
//\n\
// Файлы, имя которых начинается с _, пропускаются. Этот пример ничего не делает.\n\
\n\
console.log('Atom: пример своего скрипта');\n";

/// Создаёт папку скриптов с примером, если её ещё нет.
pub fn ensure_scripts_dir() -> PathBuf {
    let dir = scripts_dir();
    if !dir.exists() && std::fs::create_dir_all(&dir).is_ok() {
        let _ = std::fs::write(dir.join("_пример.js"), SCRIPTS_README);
    }
    dir
}

/// Читает свои скрипты и оборачивает каждый проверкой адреса.
pub fn load_user_scripts() -> String {
    let Ok(entries) = std::fs::read_dir(scripts_dir()) else { return String::new() };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case("js")))
        .filter(|p| !p.file_name().is_some_and(|n| n.to_string_lossy().starts_with('_')))
        .collect();
    files.sort();
    let mut out = String::new();
    for path in files {
        let Ok(code) = std::fs::read_to_string(&path) else { continue };
        if out.len() + code.len() > 2_000_000 {
            break; // не больше 2 МБ своих скриптов
        }
        let mut patterns = Vec::new();
        let mut all_frames = false;
        for line in code.lines().take(60) {
            let line = line.trim();
            if let Some(p) = line.strip_prefix("// @match") {
                let p = p.trim();
                if !p.is_empty() {
                    patterns.push(p.to_string());
                }
            } else if line.starts_with("// @all-frames") {
                all_frames = true;
            }
        }
        let name = serde_json::to_string(&path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()).unwrap_or_default();
        let patterns = serde_json::to_string(&patterns).unwrap_or_else(|_| "[]".into());
        let frames = if all_frames { "true" } else { "TOP" };
        out.push_str(&format!(
            "\n  if ({frames} && __atomMatch({patterns})) {{ try {{ (function () {{\n{code}\n}}).call(window); }} catch (e) {{ console.error('[Atom] ' + {name}, e); }} }}\n"
        ));
    }
    out
}

/// Папка списков фильтров: `%LOCALAPPDATA%\Atom\filters`.
fn filters_dir() -> PathBuf {
    Settings::dir().join("filters")
}

/// Загружает движок блокировки в отдельном потоке. `on_ready` вызывается до двух раз:
/// сразу с сохранённым движком и ещё раз, если списки устарели и скачаны заново
/// (тогда со временем обновления). Скачивание — только при запуске (правило 3).
/// Итог загрузки движка блокировки.
pub enum FilterEvent {
    /// Движок готов; со временем обновления списков, если их скачали.
    Ready(Arc<Blocker>, Option<u64>),
    /// Загрузка закончилась без движка: списков нет и скачать их не удалось.
    Failed,
}

pub fn spawn_filters(updated: u64, on_event: impl Fn(FilterEvent) + Send + 'static) {
    std::thread::spawn(move || {
        let dir = filters_dir();
        let _ = std::fs::create_dir_all(&dir);
        let engine_path = dir.join(filters::ENGINE_FILE);
        let cached = std::fs::read(&engine_path).ok().and_then(|b| Blocker::from_bytes(&b));
        let have_cache = cached.is_some();
        if let Some(b) = cached {
            on_event(FilterEvent::Ready(Arc::new(b), None));
        }
        let stale = store::now().saturating_sub(updated) > filters::REFRESH_SECS;
        if have_cache && !stale {
            return;
        }
        let mut downloaded = false;
        if stale {
            for (name, url) in filters::LISTS {
                let path = dir.join(name);
                let tmp = path.with_extension("download");
                if crate::updater::curl(&["-o", &tmp.to_string_lossy(), url]).is_ok()
                    && std::fs::metadata(&tmp).map(|m| m.len() > 10_000).unwrap_or(false)
                    && std::fs::rename(&tmp, &path).is_ok()
                {
                    downloaded = true;
                } else {
                    let _ = std::fs::remove_file(&tmp);
                }
            }
        }
        if have_cache && !downloaded {
            return; // нет интернета — работаем со старыми списками
        }
        let lists: Vec<String> = filters::LISTS.iter().filter_map(|(name, _)| std::fs::read_to_string(dir.join(name)).ok()).collect();
        if lists.is_empty() {
            on_event(FilterEvent::Failed); // ни старых списков, ни интернета
            return;
        }
        let blocker = Blocker::from_lists(lists);
        let tmp = engine_path.with_extension("tmp");
        if std::fs::write(&tmp, blocker.to_bytes()).is_ok() {
            let _ = std::fs::rename(&tmp, &engine_path);
        }
        on_event(FilterEvent::Ready(Arc::new(blocker), downloaded.then(store::now)));
    });
}
