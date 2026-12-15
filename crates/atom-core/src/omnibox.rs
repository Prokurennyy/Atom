//! Адресная строка: решает, адрес это или поисковый запрос.

use crate::settings::SearchEngine;

/// Превращает ввод пользователя в адрес для загрузки.
/// Пустой ввод — `None`.
pub fn resolve(input: &str, engine: SearchEngine) -> Option<String> {
    let text = input.trim();
    if text.is_empty() {
        return None;
    }
    if has_scheme(text) {
        return Some(text.to_string());
    }
    if looks_like_address(text) {
        let scheme = if is_local(text) { "http://" } else { "https://" };
        return Some(format!("{scheme}{text}"));
    }
    Some(format!("{}{}", engine.query_prefix(), encode_query(text)))
}

/// Уже полный адрес: `https://…`, `http://…`, `file:…`, `about:…`.
fn has_scheme(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    ["http://", "https://", "file:", "about:", "view-source:"]
        .iter()
        .any(|p| lower.starts_with(p))
}

/// Похоже на адрес сайта: без пробелов и с доменом вида `name.tld`,
/// или `localhost`, или IP-адрес. Порт и путь допускаются.
fn looks_like_address(text: &str) -> bool {
    if text.chars().any(char::is_whitespace) {
        return false;
    }
    let host_port = text.split(['/', '?', '#']).next().unwrap_or("");
    let host = host_port.rsplit_once(':').map_or(host_port, |(h, port)| {
        if !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()) { h } else { host_port }
    });
    if host.eq_ignore_ascii_case("localhost") || is_ipv4(host) {
        return true;
    }
    let Some((name, tld)) = host.rsplit_once('.') else {
        return false;
    };
    !name.is_empty()
        && !name.starts_with('.')
        && tld.chars().count() >= 2
        && tld.chars().all(char::is_alphabetic)
        && host.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '.')
}

fn is_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4 && parts.iter().all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
}

/// Локальные адреса открываем по http: роутеры и домашние серверы обычно без https.
fn is_local(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let host = lower.split([':', '/', '?', '#']).next().unwrap_or("");
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    if !is_ipv4(host) {
        return false;
    }
    let o: Vec<u8> = host.split('.').filter_map(|p| p.parse().ok()).collect();
    matches!(o.as_slice(), [127, ..] | [10, ..] | [192, 168, ..] | [169, 254, ..])
        || matches!(o.as_slice(), [172, b, ..] if (16..=31).contains(b))
}

/// Кодирует запрос для адреса: пробел → `+`, всё кроме букв/цифр/`-_.~` → `%XX` (UTF-8).
fn encode_query(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 3);
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(byte as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    const G: SearchEngine = SearchEngine::Google;

    #[test]
    fn empty_is_nothing() {
        assert_eq!(resolve("   ", G), None);
    }

    #[test]
    fn domains_open_as_sites() {
        assert_eq!(resolve("youtube.com", G).unwrap(), "https://youtube.com");
        assert_eq!(resolve("  github.com/Prokurennyy/Atom ", G).unwrap(), "https://github.com/Prokurennyy/Atom");
        assert_eq!(resolve("pl.wikipedia.org/wiki/Włocławek", G).unwrap(), "https://pl.wikipedia.org/wiki/Włocławek");
        assert_eq!(resolve("президент.рф", G).unwrap(), "https://президент.рф");
    }

    #[test]
    fn full_addresses_stay_as_is() {
        assert_eq!(resolve("http://example.com", G).unwrap(), "http://example.com");
        assert_eq!(resolve("HTTPS://Example.com/a?b=1", G).unwrap(), "HTTPS://Example.com/a?b=1");
    }

    #[test]
    fn local_addresses_use_http() {
        assert_eq!(resolve("localhost:3000", G).unwrap(), "http://localhost:3000");
        assert_eq!(resolve("192.168.0.1", G).unwrap(), "http://192.168.0.1");
        assert_eq!(resolve("10.0.0.1/admin", G).unwrap(), "http://10.0.0.1/admin");
        assert_eq!(resolve("172.20.1.1", G).unwrap(), "http://172.20.1.1");
        assert_eq!(resolve("8.8.8.8", G).unwrap(), "https://8.8.8.8");
        assert_eq!(resolve("localhostfan.com", G).unwrap(), "https://localhostfan.com");
    }

    #[test]
    fn words_become_search() {
        assert_eq!(resolve("rust wry", G).unwrap(), "https://www.google.com/search?q=rust+wry");
        assert_eq!(resolve("погода", G).unwrap(), "https://www.google.com/search?q=%D0%BF%D0%BE%D0%B3%D0%BE%D0%B4%D0%B0");
        assert_eq!(resolve("c++ & rust", G).unwrap(), "https://www.google.com/search?q=c%2B%2B+%26+rust");
    }

    #[test]
    fn not_domains_go_to_search() {
        // Одно слово, версия, точка в конце предложения — это запросы, а не сайты.
        assert!(resolve("atom", G).unwrap().starts_with("https://www.google.com/"));
        assert!(resolve("1.5", G).unwrap().starts_with("https://www.google.com/"));
        assert!(resolve("что такое rust.", G).unwrap().starts_with("https://www.google.com/"));
    }

    #[test]
    fn engine_is_respected() {
        assert_eq!(resolve("atom", SearchEngine::DuckDuckGo).unwrap(), "https://duckduckgo.com/?q=atom");
        assert_eq!(resolve("atom", SearchEngine::Bing).unwrap(), "https://www.bing.com/search?q=atom");
    }
}
