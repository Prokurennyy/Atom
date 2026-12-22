//! Сообщения от веб-страниц (IPC): разбор, лимиты и горячие клавиши.
//!
//! Обычный сайт может прислать только безобидные сигналы без данных. Горячие клавиши
//! браузера ловит движок (`AcceleratorKeyPressed`), а не скрипт страницы. Сигнал страницы
//! о клавише принимается, только если движок сам видел это нажатие меньше секунды назад:
//! без настоящего нажатия сайт не может вызвать ни одну команду браузера.

/// Самое длинное сообщение от обычного сайта.
pub const MAX_SIGNAL: usize = 512;
/// Самое длинное сообщение `!cls` (классы и id страницы).
pub const MAX_CLS: usize = 300_000;
/// Самое длинное сообщение от наших страниц (панель, настройки, всплывающие окна).
pub const MAX_TRUSTED: usize = 64 * 1024;
/// Сигналов от одной вкладки в секунду, остальные отбрасываются.
pub const MAX_PER_SECOND: u32 = 40;
/// Сколько живёт настоящее нажатие, которое ждёт подтверждения от страницы.
pub const KEY_CONFIRM_MS: u64 = 1000;

/// Действие горячей клавиши.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    NewTab,
    Close,
    Next,
    Prev,
    Reopen,
    Tab(u8),
    Focus,
    Home,
    History,
    Downloads,
    Bookmark,
    Bookmarks,
}

impl Key {
    /// Сочетания, которые сайт перехватить не может (как в Chrome): вкладки.
    /// Остальные сначала получает страница — если она сама обработала клавишу
    /// (Ctrl+H в Google Docs), браузер ничего не делает.
    pub fn reserved(self) -> bool {
        matches!(self, Key::NewTab | Key::Close | Key::Next | Key::Prev | Key::Reopen | Key::Tab(_))
    }

    /// Имя для сигнала страницы и команды панели.
    pub fn name(self) -> String {
        match self {
            Key::NewTab => "newtab".into(),
            Key::Close => "close".into(),
            Key::Next => "next".into(),
            Key::Prev => "prev".into(),
            Key::Reopen => "reopen".into(),
            Key::Tab(n) => format!("tab{n}"),
            Key::Focus => "focus".into(),
            Key::Home => "home".into(),
            Key::History => "history".into(),
            Key::Downloads => "downloads".into(),
            Key::Bookmark => "bookmark".into(),
            Key::Bookmarks => "bookmarks".into(),
        }
    }

    pub fn from_name(name: &str) -> Option<Key> {
        Some(match name {
            "newtab" => Key::NewTab,
            "close" => Key::Close,
            "next" => Key::Next,
            "prev" => Key::Prev,
            "reopen" => Key::Reopen,
            "focus" => Key::Focus,
            "home" => Key::Home,
            "history" => Key::History,
            "downloads" => Key::Downloads,
            "bookmark" => Key::Bookmark,
            "bookmarks" => Key::Bookmarks,
            n => {
                let d: u8 = n.strip_prefix("tab")?.parse().ok()?;
                if !(1..=9).contains(&d) {
                    return None;
                }
                Key::Tab(d)
            }
        })
    }
}

/// Сочетание клавиш Windows (виртуальный код и модификаторы) → действие браузера.
pub fn accelerator(vk: u32, ctrl: bool, shift: bool, alt: bool) -> Option<Key> {
    const TAB: u32 = 0x09;
    const PGUP: u32 = 0x21;
    const PGDN: u32 = 0x22;
    const HOME: u32 = 0x24;
    const F4: u32 = 0x73;
    const F6: u32 = 0x75;
    let ch = |c: char| vk == c as u32;
    Some(match (ctrl, shift, alt) {
        (true, true, false) if ch('T') => Key::Reopen,
        (true, true, false) if vk == TAB => Key::Prev,
        (true, true, false) if ch('O') => Key::Bookmarks,
        (true, false, false) if ch('T') => Key::NewTab,
        (true, false, false) if ch('W') || vk == F4 => Key::Close,
        (true, false, false) if vk == TAB || vk == PGDN => Key::Next,
        (true, false, false) if vk == PGUP => Key::Prev,
        (true, false, false) if (0x31..=0x39).contains(&vk) => Key::Tab((vk - 0x30) as u8),
        (true, false, false) if ch('L') => Key::Focus,
        (true, false, false) if ch('H') => Key::History,
        (true, false, false) if ch('J') => Key::Downloads,
        (true, false, false) if ch('D') => Key::Bookmark,
        (false, false, true) if ch('D') => Key::Focus,
        (false, false, true) if vk == HOME => Key::Home,
        (false, false, false) if vk == F6 => Key::Focus,
        _ => return None,
    })
}

/// Сигнал от обычной страницы (без токена).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signal {
    /// Адрес сменился без перезагрузки (одностраничный сайт).
    Nav,
    /// Страница подтверждает, что не обработала горячую клавишу сама.
    Key(Key),
    /// Скрипт модулей просит CSS для скрытия рекламы.
    Css,
    /// Классы и id страницы для общих правил скрытия рекламы.
    Cls(String),
    /// На странице есть несохранённый ввод (true) или он отправлен (false).
    Dirty(bool),
}

/// Разбор сигнала обычной страницы. Всё неизвестное и слишком длинное — `None`.
pub fn parse_signal(text: &str) -> Option<Signal> {
    let body = text.strip_prefix('!')?;
    if let Some(names) = body.strip_prefix("cls|") {
        return (text.len() <= MAX_CLS).then(|| Signal::Cls(names.to_string()));
    }
    if text.len() > MAX_SIGNAL {
        return None;
    }
    Some(match body {
        "nav" => Signal::Nav,
        "css" => Signal::Css,
        "dirty" => Signal::Dirty(true),
        "clean" => Signal::Dirty(false),
        k => Signal::Key(Key::from_name(k.strip_prefix("key|")?)?),
    })
}

/// Ограничение частоты: не больше `MAX_PER_SECOND` сигналов в секунду.
#[derive(Debug, Default, Clone)]
pub struct RateLimit {
    window_ms: u64,
    count: u32,
}

impl RateLimit {
    pub fn allow(&mut self, now_ms: u64) -> bool {
        if now_ms.saturating_sub(self.window_ms) >= 1000 {
            self.window_ms = now_ms;
            self.count = 0;
        }
        self.count += 1;
        self.count <= MAX_PER_SECOND
    }
}

/// Настоящее нажатие, которое видел движок и которое ещё может подтвердить страница.
#[derive(Debug, Default, Clone)]
pub struct PendingKey {
    key: Option<(Key, u64)>,
}

impl PendingKey {
    pub fn set(&mut self, key: Key, now_ms: u64) {
        self.key = Some((key, now_ms));
    }

    /// Подтверждение от страницы: только то же действие и не позже секунды. Одно на нажатие.
    pub fn confirm(&mut self, key: Key, now_ms: u64) -> bool {
        match self.key.take() {
            Some((k, at)) if k == key && now_ms.saturating_sub(at) <= KEY_CONFIRM_MS => true,
            other => {
                self.key = other;
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_cannot_invent_keys() {
        let mut p = PendingKey::default();
        // Сайт шлёт !key|history без нажатия — отказ.
        assert!(!p.confirm(Key::History, 1000));
        // Нажатие было — одно подтверждение, второе уже нет.
        p.set(Key::History, 1000);
        assert!(p.confirm(Key::History, 1500));
        assert!(!p.confirm(Key::History, 1600));
        // Другое действие или опоздание — отказ.
        p.set(Key::Downloads, 2000);
        assert!(!p.confirm(Key::History, 2100));
        assert!(!p.confirm(Key::Downloads, 3500));
    }

    #[test]
    fn reserved_keys_are_tab_controls() {
        for k in [Key::NewTab, Key::Close, Key::Next, Key::Prev, Key::Reopen, Key::Tab(3)] {
            assert!(k.reserved(), "{k:?}");
        }
        for k in [Key::History, Key::Downloads, Key::Bookmark, Key::Bookmarks, Key::Focus, Key::Home] {
            assert!(!k.reserved(), "{k:?}");
        }
    }

    #[test]
    fn accelerators() {
        assert_eq!(accelerator('T' as u32, true, false, false), Some(Key::NewTab));
        assert_eq!(accelerator('T' as u32, true, true, false), Some(Key::Reopen));
        assert_eq!(accelerator(0x09, true, true, false), Some(Key::Prev));
        assert_eq!(accelerator(0x35, true, false, false), Some(Key::Tab(5)));
        assert_eq!(accelerator('H' as u32, true, false, false), Some(Key::History));
        assert_eq!(accelerator('D' as u32, false, false, true), Some(Key::Focus));
        assert_eq!(accelerator('C' as u32, true, false, false), None);
        assert_eq!(accelerator('T' as u32, false, false, false), None);
        assert_eq!(accelerator('T' as u32, true, false, true), None); // AltGr = Ctrl+Alt
    }

    #[test]
    fn signals_and_limits() {
        assert_eq!(parse_signal("!nav"), Some(Signal::Nav));
        assert_eq!(parse_signal("!key|history"), Some(Signal::Key(Key::History)));
        assert_eq!(parse_signal("!key|tab9"), Some(Signal::Key(Key::Tab(9))));
        assert_eq!(parse_signal("!key|tab0"), None);
        assert_eq!(parse_signal("!key|rm -rf"), None);
        assert_eq!(parse_signal("!dirty"), Some(Signal::Dirty(true)));
        assert_eq!(parse_signal("tok|tab_new|"), None);
        assert_eq!(parse_signal(&format!("!nav{}", "x".repeat(600))), None);
        assert!(matches!(parse_signal(&format!("!cls|{}", "a ".repeat(1000))), Some(Signal::Cls(_))));
        assert_eq!(parse_signal(&format!("!cls|{}", "a".repeat(MAX_CLS))), None);
        let mut r = RateLimit::default();
        let allowed = (0..100).filter(|_| r.allow(10_000)).count();
        assert_eq!(allowed, MAX_PER_SECOND as usize);
        assert!(r.allow(11_001));
    }

    #[test]
    fn names_round_trip() {
        for k in [
            Key::NewTab,
            Key::Close,
            Key::Next,
            Key::Prev,
            Key::Reopen,
            Key::Tab(1),
            Key::Focus,
            Key::Home,
            Key::History,
            Key::Downloads,
            Key::Bookmark,
            Key::Bookmarks,
        ] {
            assert_eq!(Key::from_name(&k.name()), Some(k));
        }
    }
}
