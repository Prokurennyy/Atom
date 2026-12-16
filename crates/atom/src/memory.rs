//! Счётчик памяти: сколько занимает Atom целиком.
//!
//! Считаем «частный рабочий набор» каждого процесса — ту же цифру, что показывает
//! Диспетчер задач в колонке «Память». Процессы движка WebView2 и их тип (страница,
//! видеокарта, служебный) сообщает сам движок.

use wry::WebView;

/// Память по частям, в байтах.
#[derive(Debug, Default, Clone, Copy)]
pub struct Usage {
    /// Сам atom.exe: окно и логика на Rust.
    pub app: u64,
    /// Процессы страниц (сайт и панель адреса).
    pub pages: u64,
    /// Остальные процессы движка: главный, видеокарта, сеть и служебные.
    pub engine: u64,
}

impl Usage {
    pub fn total(&self) -> u64 {
        self.app + self.pages + self.engine
    }
}

/// Мегабайты для показа.
pub fn mb(bytes: u64) -> u64 {
    (bytes + 512 * 1024) / (1024 * 1024)
}

#[cfg(windows)]
pub fn sample(view: &WebView) -> Option<Usage> {
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Environment8, ICoreWebView2_2, COREWEBVIEW2_PROCESS_KIND, COREWEBVIEW2_PROCESS_KIND_RENDERER,
    };
    use windows_core::Interface;
    use wry::WebViewExtWindows;

    let mut usage = Usage { app: private_working_set(std::process::id()), ..Usage::default() };
    unsafe {
        let env = view.webview().cast::<ICoreWebView2_2>().ok()?.Environment().ok()?;
        let infos = env.cast::<ICoreWebView2Environment8>().ok()?.GetProcessInfos().ok()?;
        let mut count = 0u32;
        infos.Count(&mut count).ok()?;
        for i in 0..count {
            let Ok(info) = infos.GetValueAtIndex(i) else { continue };
            let (mut pid, mut kind) = (0i32, COREWEBVIEW2_PROCESS_KIND::default());
            if info.ProcessId(&mut pid).is_err() || info.Kind(&mut kind).is_err() {
                continue;
            }
            let bytes = private_working_set(pid as u32);
            if kind == COREWEBVIEW2_PROCESS_KIND_RENDERER {
                usage.pages += bytes;
            } else {
                usage.engine += bytes;
            }
        }
    }
    Some(usage)
}

/// Номера всех процессов движка (главный, страницы, видеокарта, служебные).
#[cfg(windows)]
pub fn engine_pids(view: &WebView) -> Vec<u32> {
    use webview2_com::Microsoft::Web::WebView2::Win32::{ICoreWebView2Environment8, ICoreWebView2_2};
    use windows_core::Interface;
    use wry::WebViewExtWindows;
    let mut out = Vec::new();
    unsafe {
        let Some(infos) = view
            .webview()
            .cast::<ICoreWebView2_2>()
            .and_then(|c| c.Environment())
            .and_then(|e| e.cast::<ICoreWebView2Environment8>())
            .and_then(|e| e.GetProcessInfos())
            .ok()
        else {
            return out;
        };
        let mut count = 0u32;
        if infos.Count(&mut count).is_err() {
            return out;
        }
        for i in 0..count {
            let mut pid = 0i32;
            if let Ok(info) = infos.GetValueAtIndex(i) {
                if info.ProcessId(&mut pid).is_ok() && pid > 0 {
                    out.push(pid as u32);
                }
            }
        }
    }
    out
}

#[cfg(not(windows))]
pub fn engine_pids(_view: &WebView) -> Vec<u32> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn sample(_view: &WebView) -> Option<Usage> {
    None
}

#[cfg(not(windows))]
pub fn private_working_set(_pid: u32) -> u64 {
    0
}

/// «Память (частный рабочий набор)» процесса, как в Диспетчере задач.
#[cfg(windows)]
pub fn private_working_set(pid: u32) -> u64 {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::{
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX2},
            Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
        },
    };
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return 0;
        }
        let mut counters: PROCESS_MEMORY_COUNTERS_EX2 = std::mem::zeroed();
        counters.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;
        let ok = K32GetProcessMemoryInfo(handle, &mut counters as *mut _ as *mut PROCESS_MEMORY_COUNTERS, counters.cb);
        CloseHandle(handle);
        if ok != 0 {
            counters.PrivateWorkingSetSize as u64
        } else {
            0
        }
    }
}
