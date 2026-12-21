//! Избранное на стартовой странице: пузырьки под поиском, `%LOCALAPPDATA%\Atom\favorites.json`.

use crate::store;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Сколько пузырьков можно держать (страница остаётся лёгкой и не превращается в стену).
pub const MAX: usize = 24;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Favorite {
    pub title: String,
    pub url: String,
}

#[derive(Debug, Default)]
pub struct Favorites {
    path: PathBuf,
    items: Vec<Favorite>,
}

/// Адрес из того, что ввёл человек: `github.com` → `https://github.com`.
/// Только обычные сайты: никаких javascript:, file: и пустых адресов.
pub fn normalize(input: &str) -> Option<String> {
    let s = input.trim();
    if s.is_empty() || s.chars().any(char::is_whitespace) {
        return None;
    }
    let url = if s.starts_with("https://") || s.starts_with("http://") {
        s.to_string()
    } else if s.contains("://") || s.to_ascii_lowercase().starts_with("javascript:") || s.to_ascii_lowercase().starts_with("data:") {
        return None;
    } else {
        format!("https://{s}")
    };
    let host = url.split("://").nth(1)?.split(['/', '?', '#']).next()?;
    (host.contains('.') || host.starts_with("localhost")).then_some(url)
}

/// Название по умолчанию: хост без www.
fn default_title(url: &str) -> String {
    let host = url.split("://").nth(1).unwrap_or(url).split(['/', '?', '#', ':']).next().unwrap_or(url);
    host.trim_start_matches("www.").to_string()
}

impl Favorites {
    pub fn open(path: &Path) -> Self {
        let mut items: Vec<Favorite> = store::load_json(path);
        items.retain(|f| normalize(&f.url).is_some());
        items.truncate(MAX);
        Favorites { path: path.to_path_buf(), items }
    }

    pub fn items(&self) -> &[Favorite] {
        &self.items
    }

    fn save(&self) {
        let _ = store::save_json(&self.path, &self.items);
    }

    fn entry(title: &str, url: &str) -> Option<Favorite> {
        let url = normalize(url)?;
        let title = title.trim();
        let title = if title.is_empty() { default_title(&url) } else { title.chars().take(40).collect() };
        Some(Favorite { title, url })
    }

    /// Добавить в конец. `false` — адрес не подходит или места нет.
    pub fn add(&mut self, title: &str, url: &str) -> bool {
        let Some(f) = Self::entry(title, url) else { return false };
        if self.items.len() >= MAX {
            return false;
        }
        self.items.push(f);
        self.save();
        true
    }

    /// Изменить название и адрес.
    pub fn edit(&mut self, index: usize, title: &str, url: &str) -> bool {
        let Some(f) = Self::entry(title, url) else { return false };
        let Some(slot) = self.items.get_mut(index) else { return false };
        *slot = f;
        self.save();
        true
    }

    pub fn remove(&mut self, index: usize) {
        if index < self.items.len() {
            self.items.remove(index);
            self.save();
        }
    }

    /// Перетаскивание: пузырёк `from` встаёт на место `to`.
    pub fn move_to(&mut self, from: usize, to: usize) {
        if from < self.items.len() && to < self.items.len() && from != to {
            let f = self.items.remove(from);
            self.items.insert(to, f);
            self.save();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes() {
        assert_eq!(normalize("github.com").as_deref(), Some("https://github.com"));
        assert_eq!(normalize("  http://a.com/x ").as_deref(), Some("http://a.com/x"));
        assert_eq!(normalize("localhost:8080").as_deref(), Some("https://localhost:8080"));
        for bad in ["", "привет", "javascript:alert(1)", "JavaScript:x", "file:///c:/x", "data:text/html,x", "a b.com", "ftp://a.com"] {
            assert_eq!(normalize(bad), None, "{bad}");
        }
    }

    #[test]
    fn add_edit_move_remove() {
        let dir = std::env::temp_dir().join(format!("atom-fav-{}", std::process::id()));
        let path = dir.join("favorites.json");
        let _ = std::fs::remove_file(&path);
        let mut f = Favorites::open(&path);
        assert!(f.add("", "www.youtube.com"));
        assert!(f.add("Почта", "mail.google.com"));
        assert!(f.add("Git", "github.com"));
        assert!(!f.add("x", "javascript:alert(1)"));
        assert_eq!(f.items()[0].title, "youtube.com");
        f.move_to(2, 0);
        assert_eq!(f.items()[0].title, "Git");
        assert!(f.edit(0, "GitHub", "github.com/Prokurennyy"));
        assert_eq!(f.items()[0].url, "https://github.com/Prokurennyy");
        f.remove(1);
        let again = Favorites::open(&path);
        assert_eq!(again.items().iter().map(|x| x.title.as_str()).collect::<Vec<_>>(), ["GitHub", "Почта"]);
        for i in 0..MAX {
            f.add("", &format!("s{i}.com"));
        }
        assert_eq!(f.items().len(), MAX);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
