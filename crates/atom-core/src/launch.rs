//! Счётчик неудачных запусков и безопасный режим (`launch.json`).
//!
//! Запуск считается удачным, если Atom проработал 20 секунд или был закрыт как обычно.
//! Три неудачных запуска подряд — следующий идёт в безопасном режиме: без модулей и
//! экспериментов, с проверкой обновлений сразу. Сам себя Atom никогда не перезапускает,
//! поэтому бесконечного цикла перезапусков нет.

use crate::store;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// Неудачных запусков подряд до безопасного режима.
pub const FAILS_FOR_SAFE_MODE: u32 = 3;
/// Сколько секунд работы считается удачным запуском.
pub const OK_AFTER_SECS: u64 = 20;

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Launch {
    /// Запусков подряд, которые не дошли до «удачно».
    pub failed: u32,
    /// Этот запуск — в безопасном режиме.
    pub safe_mode: bool,
    /// Версия, которая запускалась последней.
    pub version: String,
}

impl Launch {
    /// Начало запуска: решаем про безопасный режим и сразу записываем «запуск идёт».
    pub fn begin(path: &Path, version: &str) -> Launch {
        let mut l: Launch = store::load_json(path);
        l.safe_mode = l.failed >= FAILS_FOR_SAFE_MODE;
        l.failed += 1;
        l.version = version.to_string();
        let _ = store::save_json(path, &l);
        l
    }

    /// Запуск удался: счётчик в ноль. Режим этого сеанса не меняется.
    pub fn mark_ok(path: &Path) {
        let mut l: Launch = store::load_json(path);
        if l.failed != 0 {
            l.failed = 0;
            let _ = store::save_json(path, &l);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_failures_then_safe_mode() {
        let dir = std::env::temp_dir().join(format!("atom-launch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("launch.json");
        for _ in 0..3 {
            assert!(!Launch::begin(&path, "1").safe_mode); // падает, не дойдя до mark_ok
        }
        let fourth = Launch::begin(&path, "1");
        assert!(fourth.safe_mode);
        // Безопасный режим держится, пока запуск не удастся.
        assert!(Launch::begin(&path, "1").safe_mode);
        Launch::mark_ok(&path);
        assert!(!Launch::begin(&path, "1").safe_mode);
        // Удачные запуски не копят счётчик.
        Launch::mark_ok(&path);
        for _ in 0..5 {
            assert!(!Launch::begin(&path, "1").safe_mode);
            Launch::mark_ok(&path);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
