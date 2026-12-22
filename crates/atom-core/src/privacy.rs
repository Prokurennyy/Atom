//! Модули приватности адресов: чистые ссылки и «всегда HTTPS».

/// Параметры, которые только следят за переходом и ничего не дают странице.
const TRACKING: &[&str] = &[
    "fbclid",
    "gclid",
    "dclid",
    "gbraid",
    "wbraid",
    "msclkid",
    "yclid",
    "ysclid",
    "igshid",
    "mc_cid",
    "mc_eid",
    "_hsenc",
    "_hsmi",
    "mkt_tok",
    "twclid",
    "ttclid",
    "li_fat_id",
    "epik",
    "s_cid",
    "_openstat",
    "srsltid",
    "__s",
];

fn is_tracking(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("utm_") || n.starts_with("vero_") || n.starts_with("oly_") || TRACKING.contains(&n.as_str())
}

/// Адрес без следящих параметров или `None`, если убирать нечего.
pub fn clean_url(url: &str) -> Option<String> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return None;
    }
    let (rest, fragment) = match url.split_once('#') {
        Some((r, f)) => (r, Some(f)),
        None => (url, None),
    };
    let (base, query) = rest.split_once('?')?;
    let kept: Vec<&str> = query.split('&').filter(|p| !p.is_empty() && !is_tracking(p.split('=').next().unwrap_or(p))).collect();
    if kept.len() == query.split('&').filter(|p| !p.is_empty()).count() {
        return None;
    }
    let mut out = base.to_string();
    if !kept.is_empty() {
        out.push('?');
        out.push_str(&kept.join("&"));
    }
    if let Some(f) = fragment {
        out.push('#');
        out.push_str(f);
    }
    Some(out)
}

/// Локальные адреса, которые никогда не переводим на HTTPS.
fn is_local(host: &str) -> bool {
    let h = host.split(':').next().unwrap_or(host);
    h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h.ends_with(".lan")
        || h.ends_with(".home")
        || h.ends_with(".internal")
        || !h.contains('.')
        || h.starts_with('[')
        || h.split('.').all(|p| p.parse::<u8>().is_ok())
}

/// `http://site` → `https://site` для обычных сайтов. `None` — не трогаем.
pub fn https_upgrade(url: &str) -> Option<String> {
    let rest = url.strip_prefix("http://")?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or(host).to_ascii_lowercase();
    if host.is_empty() || is_local(&host) || host.contains(':') {
        return None; // свой порт почти всегда значит «HTTPS там нет»
    }
    Some(format!("https://{rest}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleans_tracking_params() {
        assert_eq!(clean_url("https://site.com/a?utm_source=x&id=5&fbclid=abc#top").as_deref(), Some("https://site.com/a?id=5#top"));
        assert_eq!(clean_url("https://site.com/a?utm_medium=x&UTM_campaign=y").as_deref(), Some("https://site.com/a"));
        assert_eq!(clean_url("https://site.com/a?id=5&q=utm_source"), None);
        assert_eq!(clean_url("https://site.com/a"), None);
        assert_eq!(clean_url("https://www.youtube.com/watch?v=abc&si=xyz"), None);
    }

    #[test]
    fn upgrades_only_public_sites() {
        assert_eq!(https_upgrade("http://example.com/a?b").as_deref(), Some("https://example.com/a?b"));
        assert_eq!(https_upgrade("http://localhost:3000/"), None);
        assert_eq!(https_upgrade("http://192.168.1.1/"), None);
        assert_eq!(https_upgrade("http://router/"), None);
        assert_eq!(https_upgrade("http://site.com:8080/"), None);
        assert_eq!(https_upgrade("https://site.com/"), None);
    }
}
