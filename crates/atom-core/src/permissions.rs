//! Разрешения сайтов: какие запросы показывать человеку, какие отклонять сразу.
//!
//! Решения хранит сам движок в профиле (если человек отметил «Запомнить»), Atom
//! только показывает окно и список сохранённого. Ничего не разрешается без человека.

/// Виды разрешений — значения `COREWEBVIEW2_PERMISSION_KIND` из SDK WebView2.
pub const MICROPHONE: i32 = 1;
pub const CAMERA: i32 = 2;
pub const GEOLOCATION: i32 = 3;
pub const NOTIFICATIONS: i32 = 4;
pub const OTHER_SENSORS: i32 = 5;
pub const CLIPBOARD_READ: i32 = 6;
pub const MULTIPLE_DOWNLOADS: i32 = 7;
pub const FILE_READ_WRITE: i32 = 8;
pub const AUTOPLAY: i32 = 9;
pub const LOCAL_FONTS: i32 = 10;
pub const MIDI_SYSEX: i32 = 11;
pub const WINDOW_MANAGEMENT: i32 = 12;

/// Что делать с запросом.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    /// Показать окно Atom и ждать решения человека.
    Ask,
    /// Отклонить сразу, без окна.
    Deny,
    /// Не вмешиваться: поведение движка по умолчанию (только автовоспроизведение —
    /// им управляет своя настройка Atom «Без автозапуска видео»).
    Engine,
}

/// Имя вида для страниц интерфейса (переводы — на стороне страницы).
pub fn kind_id(kind: i32) -> &'static str {
    match kind {
        MICROPHONE => "microphone",
        CAMERA => "camera",
        GEOLOCATION => "geolocation",
        NOTIFICATIONS => "notifications",
        OTHER_SENSORS => "sensors",
        CLIPBOARD_READ => "clipboard",
        MULTIPLE_DOWNLOADS => "downloads",
        FILE_READ_WRITE => "files",
        AUTOPLAY => "autoplay",
        LOCAL_FONTS => "fonts",
        MIDI_SYSEX => "midi",
        WINDOW_MANAGEMENT => "windows",
        _ => "other",
    }
}

/// Источник запроса для показа и хранения: `https://site.com` или `https://site.com:8443`.
pub fn origin(uri: &str) -> Option<String> {
    let (scheme, rest) = uri.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?.to_ascii_lowercase();
    (!host.is_empty()).then(|| format!("{scheme}://{host}"))
}

/// Решение без человека или «спросить». `internal` — адрес служебных страниц Atom.
pub fn policy(kind: i32, uri: &str, internal: &str) -> Policy {
    if kind == AUTOPLAY {
        return Policy::Engine;
    }
    if uri.starts_with(internal) || origin(uri).is_none() {
        return Policy::Deny; // служебным страницам и не-сайтам (file:, data:, blob:) разрешения не нужны
    }
    if kind == MIDI_SYSEX || kind == 0 {
        return Policy::Deny; // MIDI SysEx может перепрошить устройство; неизвестное — не разрешаем вслепую
    }
    Policy::Ask
}

/// Отмечать ли «Запомнить для этого сайта» по умолчанию. Для одноразовых вещей — нет.
pub fn remember_by_default(kind: i32) -> bool {
    !matches!(kind, CLIPBOARD_READ | MULTIPLE_DOWNLOADS | FILE_READ_WRITE)
}

#[cfg(test)]
mod tests {
    use super::*;
    const INTERNAL: &str = "https://atom.localhost/";

    #[test]
    fn origins() {
        assert_eq!(origin("https://Meet.Google.com/abc-def?x=1").as_deref(), Some("https://meet.google.com"));
        assert_eq!(origin("http://localhost:8123/page").as_deref(), Some("http://localhost:8123"));
        assert_eq!(origin("https://user:pw@site.com/").as_deref(), Some("https://site.com"));
        assert_eq!(origin("file:///C:/x.html"), None);
        assert_eq!(origin("data:text/html,x"), None);
    }

    #[test]
    fn nothing_is_granted_silently() {
        // Политика сама ничего не разрешает: либо окно, либо отказ (автозапуск — своя настройка Atom).
        for kind in (0..=12).filter(|k| *k != AUTOPLAY) {
            assert_ne!(policy(kind, "https://site.com/", INTERNAL), Policy::Engine, "{kind}");
        }
    }

    #[test]
    fn policies() {
        assert_eq!(policy(CAMERA, "https://meet.example.com/r", INTERNAL), Policy::Ask);
        assert_eq!(policy(NOTIFICATIONS, "https://site.com/", INTERNAL), Policy::Ask);
        assert_eq!(policy(CAMERA, "https://atom.localhost/settings", INTERNAL), Policy::Deny);
        assert_eq!(policy(GEOLOCATION, "file:///C:/a.html", INTERNAL), Policy::Deny);
        assert_eq!(policy(MIDI_SYSEX, "https://site.com/", INTERNAL), Policy::Deny);
        assert_eq!(policy(0, "https://site.com/", INTERNAL), Policy::Deny);
        assert_eq!(policy(AUTOPLAY, "https://site.com/", INTERNAL), Policy::Engine);
        assert!(remember_by_default(CAMERA) && !remember_by_default(CLIPBOARD_READ));
        assert_eq!(kind_id(MULTIPLE_DOWNLOADS), "downloads");
    }
}
