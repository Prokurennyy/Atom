//! Блокировка рекламы и трекеров: движок adblock-rust (тот же, что в Brave) со
//! списками EasyList, EasyPrivacy и RU AdList.
//!
//! Списки скачиваются при запуске не чаще раза в 4 дня. Собранный движок
//! сохраняется в `engine.dat`: при следующем запуске он грузится за доли секунды,
//! без разбора десятков тысяч правил.

use adblock::{
    lists::{FilterSet, ParseOptions},
    request::Request,
    Engine,
};
use std::collections::HashSet;

/// Списки фильтров: имя файла и адрес.
pub const LISTS: &[(&str, &str)] = &[
    ("easylist.txt", "https://easylist.to/easylist/easylist.txt"),
    ("easyprivacy.txt", "https://easylist.to/easylist/easyprivacy.txt"),
    ("ruadlist.txt", "https://easylist-downloads.adblockplus.org/advblock+cssfixes.txt"),
];

/// Как часто обновлять списки (проверка только при запуске).
pub const REFRESH_SECS: u64 = 4 * 24 * 60 * 60;

/// Файл с собранным движком в папке фильтров.
pub const ENGINE_FILE: &str = "engine.dat";

/// Самый большой список классов и id со страницы, который мы примем.
const MAX_NAMES: usize = 3000;

pub struct Blocker {
    engine: Engine,
}

impl Blocker {
    /// Собирает движок из текстов списков (секунда-две — только в фоновом потоке).
    pub fn from_lists(lists: Vec<String>) -> Blocker {
        let mut set = FilterSet::new(false);
        for text in lists {
            set.add_filter_list(text, ParseOptions::default());
        }
        Blocker { engine: Engine::new_with_filter_set(set) }
    }

    /// Загружает движок, сохранённый `to_bytes`. Испорченный файл — `None`.
    pub fn from_bytes(bytes: &[u8]) -> Option<Blocker> {
        let mut engine = Engine::default();
        engine.deserialize(bytes).ok()?;
        Some(Blocker { engine })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.engine.serialize()
    }

    /// Блокировать ли запрос. `kind` — тип запроса в терминах списков:
    /// `script`, `image`, `stylesheet`, `sub_frame`, `xhr`, `media`, `font`, `ping`, `websocket`, `other`.
    pub fn should_block(&self, url: &str, page_url: &str, kind: &str) -> bool {
        if !url.starts_with("http") {
            return false;
        }
        match Request::new(url, page_url, kind, "get") {
            Ok(request) => self.engine.check_network_request(&request).should_block(),
            Err(_) => false,
        }
    }

    /// CSS, который прячет рекламные блоки на этой странице (правила для этого сайта).
    /// Возвращает CSS, исключения и запрет общих правил для сайта.
    pub fn page_css(&self, page_url: &str) -> (String, HashSet<String>, bool) {
        let res = self.engine.url_cosmetic_resources(page_url);
        let mut selectors: Vec<&String> = res.hide_selectors.iter().collect();
        selectors.sort();
        (hide_css(selectors.into_iter().map(|s| s.as_str())), res.exceptions, res.generichide)
    }

    /// CSS по общим правилам для классов и id, найденных на странице.
    /// `names` — строка со страницы: `классы через пробел|id через пробел`.
    pub fn generic_css(&self, names: &str, exceptions: &HashSet<String>) -> String {
        let (classes, ids) = names.split_once('|').unwrap_or((names, ""));
        let valid = |s: &&str| !s.is_empty() && s.len() <= 100 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        let classes: Vec<&str> = classes.split(' ').filter(valid).take(MAX_NAMES).collect();
        let ids: Vec<&str> = ids.split(' ').filter(valid).take(MAX_NAMES).collect();
        let selectors = self.engine.hidden_class_id_selectors(classes, ids, exceptions);
        hide_css(selectors.iter().map(|s| s.as_str()))
    }
}

/// Каждый селектор — отдельным правилом: один непонятный движку селектор
/// не должен отменить все остальные.
fn hide_css<'a>(selectors: impl Iterator<Item = &'a str>) -> String {
    let mut css = String::new();
    for s in selectors {
        if s.contains('{') || s.contains('}') || s.contains("</") {
            continue;
        }
        css.push_str(s);
        css.push_str("{display:none!important}\n");
    }
    css
}

/// Хост адреса без `www.`, в нижнем регистре: `https://www.Site.com/a` → `site.com`.
pub fn host(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host);
    let host = if host.starts_with('[') { host } else { host.split(':').next().unwrap_or(host) };
    host.trim_start_matches("www.").to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIST: &str = "||ads.example.com^\n||tracker.net^$third-party\n@@||ads.example.com/allowed.js\nexample.org##.banner\n##.ad-slot\n";

    fn blocker() -> Blocker {
        Blocker::from_lists(vec![LIST.to_string()])
    }

    #[test]
    fn blocks_listed_requests() {
        let b = blocker();
        assert!(b.should_block("https://ads.example.com/x.js", "https://news.com/", "script"));
        assert!(!b.should_block("https://ads.example.com/allowed.js", "https://news.com/", "script"));
        assert!(!b.should_block("https://cdn.news.com/app.js", "https://news.com/", "script"));
        // Только сторонние запросы к трекеру.
        assert!(b.should_block("https://tracker.net/p.gif", "https://news.com/", "image"));
        assert!(!b.should_block("https://tracker.net/p.gif", "https://tracker.net/", "image"));
        assert!(!b.should_block("data:image/png;base64,AAA", "https://news.com/", "image"));
    }

    #[test]
    fn survives_serialization() {
        let bytes = blocker().to_bytes();
        let b = Blocker::from_bytes(&bytes).expect("движок загружается");
        assert!(b.should_block("https://ads.example.com/x.js", "https://news.com/", "script"));
        assert!(Blocker::from_bytes(b"garbage").is_none());
    }

    #[test]
    fn cosmetic_rules() {
        let b = blocker();
        let (css, exceptions, generichide) = b.page_css("https://example.org/page");
        assert!(css.contains(".banner{display:none!important}"));
        assert!(!generichide);
        let generic = b.generic_css("ad-slot other|main", &exceptions);
        assert!(generic.contains(".ad-slot{display:none!important}"));
        // Мусор со страницы отбрасывается.
        assert_eq!(b.generic_css("a{b}|<x>", &exceptions), "");
    }

    #[test]
    fn hosts() {
        assert_eq!(host("https://www.YouTube.com/watch?v=1"), "youtube.com");
        assert_eq!(host("http://user@site.org:8080/a"), "site.org");
        assert_eq!(host("https://a.b.c"), "a.b.c");
    }
}

#[cfg(test)]
mod thread_tests {
    /// Движок собирается в фоновом потоке и используется из окна.
    #[test]
    fn blocker_is_send_and_sync() {
        fn check<T: Send + Sync>() {}
        check::<super::Blocker>();
    }
}

/// Замер на настоящих списках (запускает автосборка, списки качает она же):
/// `ATOM_LISTS=папка cargo test -p atom-core --release -- --ignored real_lists --nocapture`.
#[cfg(test)]
mod real_lists {
    use super::*;
    use std::time::Instant;

    #[test]
    #[ignore]
    fn real_lists() {
        let dir = std::env::var("ATOM_LISTS").expect("ATOM_LISTS");
        let mut lists = Vec::new();
        for (name, _) in LISTS {
            let text = std::fs::read_to_string(std::path::Path::new(&dir).join(name)).expect(name);
            println!("{name}: {} КБ, {} строк", text.len() / 1024, text.lines().count());
            lists.push(text);
        }
        let t = Instant::now();
        let b = Blocker::from_lists(lists);
        println!("сборка движка: {} мс", t.elapsed().as_millis());
        let bytes = b.to_bytes();
        println!("engine.dat: {} КБ", bytes.len() / 1024);
        let t = Instant::now();
        let b = Blocker::from_bytes(&bytes).expect("загрузка");
        println!("загрузка engine.dat: {} мс", t.elapsed().as_millis());
        let urls = [
            ("https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js", "script", true),
            ("https://www.google-analytics.com/analytics.js", "script", true),
            ("https://mc.yandex.ru/metrika/tag.js", "script", true),
            ("https://cdn.jsdelivr.net/npm/vue@3/dist/vue.global.js", "script", false),
            ("https://news.com/static/app.css", "stylesheet", false),
        ];
        for (url, kind, expected) in urls {
            let got = b.should_block(url, "https://news.com/", kind);
            println!("{url}: {}", if got { "блок" } else { "пропуск" });
            assert_eq!(got, expected, "{url}");
        }
        let t = Instant::now();
        for i in 0..10_000 {
            let _ = b.should_block(&format!("https://cdn{}.example.net/a/b{i}.js?x={i}", i % 50), "https://news.com/", "script");
        }
        println!("10 000 проверок: {} мс", t.elapsed().as_millis());
        let (css, _, _) = b.page_css("https://www.youtube.com/");
        println!("CSS для youtube.com: {} правил", css.lines().count());
    }
}
