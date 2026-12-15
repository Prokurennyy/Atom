//! Понятные сообщения вместо тихого падения.
//!
//! В релизе у Atom нет консоли, поэтому без этого модуля любая ошибка запуска
//! выглядела бы так: дважды кликнул — и ничего не произошло.

use atom_core::settings::Settings;

/// Ссылка на установщик движка WebView2 от Microsoft.
const WEBVIEW2_URL: &str = "https://go.microsoft.com/fwlink/p/?LinkId=2124703";

/// При панике: записать причину в `%LOCALAPPDATA%\Atom\crash.log` и показать окно.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let text = format!("{info}");
        let log = Settings::dir().join("crash.log");
        let _ = std::fs::create_dir_all(Settings::dir());
        let _ = std::fs::write(&log, &text);
        message_box(&format!(
            "Atom неожиданно закрылся.\n\n{text}\n\nПодробности сохранены в:\n{}",
            log.display()
        ));
    }));
}

/// Ошибка до появления окна. Самая частая причина — нет движка WebView2.
pub fn show_startup_error(error: &str) {
    message_box(&format!(
        "Atom не смог запуститься.\n\n\
         Скорее всего, на компьютере нет движка Microsoft Edge WebView2. \
         В Windows 11 он есть всегда, в Windows 10 иногда отсутствует.\n\n\
         Установить его можно бесплатно с сайта Microsoft:\n{WEBVIEW2_URL}\n\n\
         Техническая причина: {error}"
    ));
}

#[cfg(windows)]
fn message_box(text: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let (text, title) = (wide(text), wide("Atom"));
    unsafe {
        MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR);
    }
}

#[cfg(not(windows))]
fn message_box(text: &str) {
    eprintln!("{text}");
}
