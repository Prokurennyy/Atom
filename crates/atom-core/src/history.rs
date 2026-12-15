//! История посещений: `%LOCALAPPDATA%\Atom\history.jsonl`.
//!
//! Файл — журнал: каждая запись дописывается строкой в конец, без перезаписи всего
//! файла. Уточнение заголовка — та же запись с тем же `id`, побеждает последняя.
//! При запуске старое (по сроку хранения) выбрасывается, и файл сжимается.

use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    io::Write,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Visit {
    pub id: u64,
    pub url: String,
    pub title: String,
    /// Время, секунды Unix.
    pub time: u64,
}

#[derive(Debug, Default)]
pub struct History {
    path: PathBuf,
    /// Старые в начале, новые в конце.
    visits: Vec<Visit>,
    next_id: u64,
}

impl History {
    /// Читает журнал, убирает записи старше `keep_days` (0 — хранить всё) и сжимает файл.
    pub fn open(path: &Path, keep_days: u32, now: u64) -> Self {
        let mut by_id: HashMap<u64, Visit> = HashMap::new();
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines() {
                if let Ok(v) = serde_json::from_str::<Visit>(line) {
                    by_id.insert(v.id, v);
                }
            }
        }
        let cutoff = if keep_days == 0 { 0 } else { now.saturating_sub(keep_days as u64 * 86_400) };
        let mut visits: Vec<Visit> = by_id.into_values().filter(|v| v.time >= cutoff).collect();
        visits.sort_by_key(|v| (v.time, v.id));
        let next_id = visits.iter().map(|v| v.id).max().unwrap_or(0) + 1;
        let history = History { path: path.to_path_buf(), visits, next_id };
        let _ = history.rewrite();
        history
    }

    pub fn visits(&self) -> &[Visit] {
        &self.visits
    }

    /// Новое посещение. Повтор того же адреса подряд не записывается.
    /// Возвращает id записи — по нему потом уточняется заголовок.
    pub fn add(&mut self, url: &str, title: &str, now: u64) -> Option<u64> {
        if url.is_empty() || self.visits.last().is_some_and(|v| v.url == url) {
            return self.visits.last().filter(|v| v.url == url).map(|v| v.id);
        }
        let visit = Visit { id: self.next_id, url: url.into(), title: title.into(), time: now };
        self.next_id += 1;
        let _ = self.append(&visit);
        let id = visit.id;
        self.visits.push(visit);
        Some(id)
    }

    /// Заголовок пришёл позже адреса — уточняем запись.
    pub fn set_title(&mut self, id: u64, title: &str) {
        let Some(v) = self.visits.iter_mut().rev().find(|v| v.id == id) else { return };
        if v.title == title {
            return;
        }
        v.title = title.into();
        let updated = v.clone();
        let _ = self.append(&updated);
    }

    /// Последние `limit` посещений, новые первыми.
    pub fn recent(&self, limit: usize) -> Vec<&Visit> {
        self.visits.iter().rev().take(limit).collect()
    }

    pub fn clear(&mut self) {
        self.visits.clear();
        let _ = std::fs::remove_file(&self.path);
    }

    pub fn delete(&mut self, id: u64) {
        self.visits.retain(|v| v.id != id);
        let _ = self.rewrite();
    }

    fn append(&self, visit: &Visit) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(&self.path)?;
        writeln!(file, "{}", serde_json::to_string(visit).map_err(std::io::Error::other)?)
    }

    fn rewrite(&self) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut text = String::new();
        for v in &self.visits {
            text.push_str(&serde_json::to_string(v).map_err(std::io::Error::other)?);
            text.push('\n');
        }
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("atom-hist-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("history.jsonl")
    }

    #[test]
    fn add_title_reload() {
        let p = tmp("a");
        let mut h = History::open(&p, 90, 1_000_000);
        let id = h.add("https://a.com", "", 1_000_000).unwrap();
        h.set_title(id, "A");
        assert_eq!(h.add("https://a.com", "", 1_000_001), Some(id)); // повтор подряд
        h.add("https://b.com", "B", 1_000_002);
        let h2 = History::open(&p, 90, 1_000_010);
        let titles: Vec<_> = h2.recent(10).iter().map(|v| v.title.clone()).collect();
        assert_eq!(titles, ["B", "A"]);
    }

    #[test]
    fn prunes_old_and_clears() {
        let p = tmp("b");
        let mut h = History::open(&p, 0, 0);
        h.add("https://old.com", "", 0);
        h.add("https://new.com", "", 40 * 86_400);
        let h2 = History::open(&p, 30, 41 * 86_400);
        assert_eq!(h2.visits().len(), 1);
        let mut h3 = History::open(&p, 0, 41 * 86_400);
        h3.clear();
        assert!(History::open(&p, 0, 0).visits().is_empty());
    }

    #[test]
    fn delete_one() {
        let p = tmp("c");
        let mut h = History::open(&p, 0, 0);
        let a = h.add("https://a.com", "", 1).unwrap();
        h.add("https://b.com", "", 2);
        h.delete(a);
        assert_eq!(History::open(&p, 0, 3).visits().len(), 1);
    }
}
