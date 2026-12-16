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

/// Сбой в машинном коде (не паника Rust): записать `crash-native.log` и `crash.dmp`.
/// Так видно, где упало — в Atom или в движке WebView2 (`EmbeddedBrowserWebView.dll`).
/// Дальше сбой идёт к Windows как обычно (журнал событий, отчёт об ошибке).
#[cfg(windows)]
pub fn install_native_crash_log() {
    use windows_sys::Win32::System::Diagnostics::Debug::SetUnhandledExceptionFilter;
    let _ = native::PATHS.set(native::Paths {
        log: Settings::dir().join("crash-native.log"),
        dump: Settings::dir().join("crash.dmp").to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect(),
    });
    unsafe {
        SetUnhandledExceptionFilter(Some(native::filter));
    }
}

#[cfg(not(windows))]
pub fn install_native_crash_log() {}

#[cfg(windows)]
mod native {
    use std::{path::PathBuf, sync::OnceLock};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GENERIC_WRITE, HMODULE, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{CreateFileW, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL},
        System::{
            Diagnostics::Debug::{MiniDumpNormal, MiniDumpWriteDump, EXCEPTION_POINTERS, MINIDUMP_EXCEPTION_INFORMATION},
            LibraryLoader::{GetModuleFileNameW, GetModuleHandleExW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT},
            Threading::{GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId},
        },
    };

    pub struct Paths {
        pub log: PathBuf,
        pub dump: Vec<u16>,
    }
    pub static PATHS: OnceLock<Paths> = OnceLock::new();

    /// Модуль (dll/exe), в котором лежит адрес.
    unsafe fn module_of(addr: *const core::ffi::c_void) -> String {
        let mut module: HMODULE = std::ptr::null_mut();
        let flags = GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
        if GetModuleHandleExW(flags, addr as *const u16, &mut module) == 0 {
            return "неизвестный модуль".into();
        }
        let mut buf = [0u16; 520];
        let n = GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) as usize;
        let path = String::from_utf16_lossy(&buf[..n]);
        let offset = addr as usize - module as usize;
        format!("{path}+0x{offset:x}")
    }

    pub unsafe extern "system" fn filter(info: *const EXCEPTION_POINTERS) -> i32 {
        let Some(paths) = PATHS.get() else { return 0 };
        let (code, addr) = match info.as_ref().and_then(|i| i.ExceptionRecord.as_ref()) {
            Some(r) => (r.ExceptionCode as u32, r.ExceptionAddress as *const core::ffi::c_void),
            None => (0, std::ptr::null()),
        };
        let module = module_of(addr);
        let engine = module.to_lowercase().contains("embeddedbrowserwebview") || module.to_lowercase().contains("webview2");
        let text = format!(
            "{}\nверсия: {}\nкод: 0x{code:08X}\nгде: {module}\n",
            if engine { "Сбой в движке WebView2" } else { "Сбой в машинном коде Atom" },
            crate::updater::VERSION,
        );
        let _ = std::fs::write(&paths.log, text);
        let file = CreateFileW(paths.dump.as_ptr(), GENERIC_WRITE, 0, std::ptr::null(), CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, std::ptr::null_mut());
        if file != INVALID_HANDLE_VALUE {
            let exc = MINIDUMP_EXCEPTION_INFORMATION { ThreadId: GetCurrentThreadId(), ExceptionPointers: info as *mut _, ClientPointers: 0 };
            MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), file, MiniDumpNormal, &exc, std::ptr::null(), std::ptr::null());
            CloseHandle(file);
        }
        0 // EXCEPTION_CONTINUE_SEARCH: дальше — обычная обработка Windows
    }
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
