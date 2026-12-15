//! Сеанс: открытые вкладки и окно. `%LOCALAPPDATA%\Atom\session.json`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedTab {
    pub url: String,
    pub title: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SavedWindow {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub maximized: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Session {
    pub tabs: Vec<SavedTab>,
    pub active: usize,
    pub window: Option<SavedWindow>,
}

impl Session {
    /// Активная вкладка с проверкой границ.
    pub fn active_index(&self) -> usize {
        self.active.min(self.tabs.len().saturating_sub(1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_bounds() {
        let s = Session {
            tabs: vec![SavedTab { url: "https://a.com".into(), title: "A".into() }],
            active: 5,
            window: Some(SavedWindow { x: 10, y: 20, width: 1280, height: 800, maximized: false }),
        };
        let back: Session = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.active_index(), 0);
        assert_eq!(Session::default().active_index(), 0);
        let old: Session = serde_json::from_str("{\"tabs\":[]}").unwrap();
        assert!(old.window.is_none());
    }
}
