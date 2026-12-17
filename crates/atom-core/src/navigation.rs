//! Решения о переходах главного кадра: «Всегда HTTPS» и чистые ссылки.
//! Чистая логика без движка — покрыта тестами.

use crate::{filters::host, privacy};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Nav {
    /// Пропустить переход как есть.
    Allow,
    /// Отменить и открыть HTTPS-версию (запомнить исходный HTTP-адрес для отката).
    Upgrade(String),
    /// Отменить и открыть адрес без меток слежки.
    Clean(String),
}

/// Что делать с переходом на `url`.
///
/// `http_ok` — сайт уже в исключениях HTTPS на этот сеанс. `just_upgraded` — адрес,
/// который мы только что перевели на HTTPS в этой вкладке (навигация ещё не закончилась).
/// Если сервер сам вернул тот же сайт на HTTP — это не ошибка, а его правило: второй раз
/// не повышаем, иначе вечный цикл. Тогда второй элемент ответа — `true`: сайт добавить
/// в исключения.
pub fn decide(url: &str, https_on: bool, clean_on: bool, http_ok: bool, just_upgraded: Option<&str>) -> (Nav, bool) {
    if !url.starts_with("http") {
        return (Nav::Allow, false);
    }
    let mut mark_http = false;
    if https_on && !http_ok {
        if let Some(secure) = privacy::https_upgrade(url) {
            let same_site = just_upgraded.is_some_and(|prev| host(prev) == host(url));
            if same_site {
                mark_http = true; // сервер перенаправил HTTPS → HTTP
            } else {
                return (Nav::Upgrade(secure), false);
            }
        }
    }
    if clean_on {
        if let Some(cleaned) = privacy::clean_url(url) {
            return (Nav::Clean(cleaned), mark_http);
        }
    }
    (Nav::Allow, mark_http)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrades_then_respects_server_downgrade() {
        // Первый переход: http → https.
        assert_eq!(decide("http://old.site/a", true, true, false, None), (Nav::Upgrade("https://old.site/a".into()), false));
        // Сервер вернул на http тот же сайт: пропускаем и запоминаем, цикла нет.
        assert_eq!(decide("http://old.site/a", true, true, false, Some("http://old.site/a")), (Nav::Allow, true));
        assert_eq!(decide("http://www.old.site/", true, true, false, Some("http://old.site/a")), (Nav::Allow, true));
        // Сайт в исключениях — больше не трогаем.
        assert_eq!(decide("http://old.site/b", true, true, true, None), (Nav::Allow, false));
        // Другой сайт повышается как обычно.
        assert_eq!(decide("http://other.site/", true, true, false, Some("http://old.site/a")), (Nav::Upgrade("https://other.site/".into()), false));
    }

    #[test]
    fn clean_links_and_no_loops() {
        assert_eq!(decide("https://s.com/?utm_source=x&id=1", true, true, false, None), (Nav::Clean("https://s.com/?id=1".into()), false));
        // Очищенный адрес второй раз не трогается.
        assert_eq!(decide("https://s.com/?id=1", true, true, false, None), (Nav::Allow, false));
        assert_eq!(decide("https://s.com/?utm_source=x", false, false, false, None), (Nav::Allow, false));
        assert_eq!(decide("about:blank", true, true, false, None), (Nav::Allow, false));
        // Локальные адреса не повышаются.
        assert_eq!(decide("http://127.0.0.1:8123/", true, true, false, None), (Nav::Allow, false));
        // Откат с меткой и чисткой: сначала очистка, сайт уже помечен.
        assert_eq!(decide("http://old.site/?fbclid=1", true, true, false, Some("http://old.site/")), (Nav::Clean("http://old.site/".into()), true));
    }
}
