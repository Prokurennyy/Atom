//! Подсказки адресной строки из закладок и истории.

use crate::{bookmarks::Bookmark, history::Visit};
use serde::Serialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Suggestion {
    pub url: String,
    pub title: String,
    pub bookmark: bool,
}

/// Адрес без `https://` и `www.` — так его и печатают.
fn bare(url: &str) -> &str {
    let u = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    u.strip_prefix("www.").unwrap_or(u)
}

/// До `limit` подсказок для набранного текста. Смотрим не больше 5000 последних посещений.
pub fn suggest(query: &str, bookmarks: &[Bookmark], visits: &[Visit], now: u64, limit: usize) -> Vec<Suggestion> {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return Vec::new();
    }
    let words: Vec<&str> = q.split_whitespace().collect();

    struct Candidate<'a> {
        title: &'a str,
        bookmark: bool,
        visits: u32,
        last: u64,
    }
    let mut all: HashMap<&str, Candidate> = HashMap::new();
    for v in visits.iter().rev().take(5000) {
        let c = all.entry(v.url.as_str()).or_insert(Candidate { title: &v.title, bookmark: false, visits: 0, last: v.time });
        c.visits += 1;
        if c.title.is_empty() {
            c.title = &v.title;
        }
    }
    for b in bookmarks {
        let c = all.entry(b.url.as_str()).or_insert(Candidate { title: &b.title, bookmark: false, visits: 0, last: 0 });
        c.bookmark = true;
        if !b.title.is_empty() {
            c.title = &b.title;
        }
    }

    let mut scored: Vec<(i64, &str, &Candidate)> = all
        .iter()
        .filter(|(url, _)| url.starts_with("http") && !url.starts_with("https://atom.localhost"))
        .filter_map(|(url, c)| {
            let addr = bare(url).to_lowercase();
            let title = c.title.to_lowercase();
            if !words.iter().all(|w| addr.contains(w) || title.contains(w)) {
                return None;
            }
            let mut score = i64::from(c.visits.min(20)) * 2;
            if c.bookmark {
                score += 50;
            }
            if addr.starts_with(&q) {
                score += 40;
                // Главная страница сайта выше вложенных: «you» → youtube.com.
                score += 20 - addr.len().min(20) as i64;
            } else if title.starts_with(&q) {
                score += 15;
            }
            if now.saturating_sub(c.last) < 7 * 24 * 3600 && c.visits > 0 {
                score += 10;
            }
            Some((score, *url, c))
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.len().cmp(&b.1.len())));
    scored
        .into_iter()
        .take(limit)
        .map(|(_, url, c)| Suggestion { url: url.to_string(), title: c.title.to_string(), bookmark: c.bookmark })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visit(url: &str, title: &str, time: u64) -> Visit {
        Visit { id: 0, url: url.into(), title: title.into(), time }
    }

    #[test]
    fn ranks_by_prefix_bookmarks_and_visits() {
        let visits = vec![
            visit("https://www.youtube.com/watch?v=1", "Видео", 100),
            visit("https://www.youtube.com/", "YouTube", 200),
            visit("https://www.youtube.com/", "YouTube", 300),
            visit("https://news.com/you-must-read", "Новость", 300),
            visit("https://atom.localhost/settings", "Настройки", 300),
        ];
        let marks = vec![Bookmark { url: "https://github.com/Prokurennyy/Atom".into(), title: "Atom".into(), added: 1 }];
        let s = suggest("you", &marks, &visits, 400, 6);
        assert_eq!(s[0].url, "https://www.youtube.com/");
        assert_eq!(s.len(), 3);
        let s = suggest("atom", &marks, &visits, 400, 6);
        assert_eq!(s.len(), 1);
        assert!(s[0].bookmark);
        assert!(suggest("  ", &marks, &visits, 400, 6).is_empty());
        // Несколько слов — все должны найтись.
        assert_eq!(suggest("you видео", &marks, &visits, 400, 6).len(), 1);
    }
}
