//! Закладки: `%LOCALAPPDATA%\Atom\bookmarks.json`.

use crate::store;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bookmark {
    pub url: String,
    pub title: String,
    pub added: u64,
}

#[derive(Debug, Default)]
pub struct Bookmarks {
    path: PathBuf,
    items: Vec<Bookmark>,
}

impl Bookmarks {
    pub fn open(path: &Path) -> Self {
        Bookmarks { path: path.to_path_buf(), items: store::load_json(path) }
    }

    pub fn items(&self) -> &[Bookmark] {
        &self.items
    }

    pub fn contains(&self, url: &str) -> bool {
        !url.is_empty() && self.items.iter().any(|b| b.url == url)
    }

    /// Добавить или убрать. Возвращает, стала ли страница закладкой.
    pub fn toggle(&mut self, url: &str, title: &str, now: u64) -> bool {
        if url.is_empty() {
            return false;
        }
        let added = if self.contains(url) {
            self.items.retain(|b| b.url != url);
            false
        } else {
            let title = if title.trim().is_empty() { url } else { title };
            self.items.push(Bookmark { url: url.into(), title: title.into(), added: now });
            true
        };
        let _ = store::save_json(&self.path, &self.items);
        added
    }

    pub fn remove(&mut self, url: &str) {
        self.items.retain(|b| b.url != url);
        let _ = store::save_json(&self.path, &self.items);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggle_persists() {
        let dir = std::env::temp_dir().join(format!("atom-bm-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = dir.join("bookmarks.json");
        let mut b = Bookmarks::open(&p);
        assert!(b.toggle("https://a.com", "A", 1));
        assert!(b.toggle("https://b.com", "", 2));
        assert!(Bookmarks::open(&p).contains("https://a.com"));
        assert_eq!(Bookmarks::open(&p).items()[1].title, "https://b.com");
        assert!(!b.toggle("https://a.com", "A", 3));
        assert!(!Bookmarks::open(&p).contains("https://a.com"));
        assert!(!b.toggle("", "x", 4));
    }
}
