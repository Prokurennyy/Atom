//! Прямые вызовы движка WebView2 — то, чего нет в wry.
//!
//! - заморозка вкладки и урезание её памяти (лестница сна);
//! - играет ли вкладка звук;
//! - номер главного кадра вкладки — по нему память процессов делится по вкладкам;
//! - память по процессам с привязкой к кадрам;
//! - пароли, автозаполнение и очистка данных профиля.

use wry::WebView;

/// Что очистить в профиле движка.
#[derive(Clone, Copy)]
pub enum Clear {
    Passwords,
    History,
}

#[cfg(windows)]
mod imp {
    use super::Clear;
    use crate::memory;
    use webview2_com::{
        ClearBrowsingDataCompletedHandler, GetProcessExtendedInfosCompletedHandler,
        Microsoft::Web::WebView2::Win32::*, TrySuspendCompletedHandler,
    };
    use windows_core::{Interface, BOOL};
    use wry::{MemoryUsageLevel, WebView, WebViewExtWindows};

    pub fn freeze(view: &WebView, freeze: bool) {
        let level = if freeze { MemoryUsageLevel::Low } else { MemoryUsageLevel::Normal };
        let _ = view.set_memory_usage_level(level);
        if let Ok(core) = view.webview().cast::<ICoreWebView2_3>() {
            unsafe {
                if freeze {
                    let done = TrySuspendCompletedHandler::create(Box::new(|_, _| Ok(())));
                    let _ = core.TrySuspend(&done);
                } else {
                    let _ = core.Resume();
                }
            }
        }
    }

    pub fn playing_audio(view: &WebView) -> bool {
        let Ok(core) = view.webview().cast::<ICoreWebView2_8>() else { return false };
        let mut playing = BOOL::default();
        unsafe { core.IsDocumentPlayingAudio(&mut playing).is_ok() && playing.as_bool() }
    }

    pub fn main_frame_id(view: &WebView) -> Option<u32> {
        let core = view.webview().cast::<ICoreWebView2_20>().ok()?;
        let mut id = 0u32;
        unsafe { core.FrameId(&mut id).ok()? };
        Some(id)
    }

    fn profile(view: &WebView) -> Option<ICoreWebView2Profile> {
        unsafe { view.webview().cast::<ICoreWebView2_13>().ok()?.Profile().ok() }
    }

    pub fn configure_profile(view: &WebView, save_passwords: bool, autofill: bool) {
        let Some(p) = profile(view).and_then(|p| p.cast::<ICoreWebView2Profile6>().ok()) else { return };
        unsafe {
            let _ = p.SetIsPasswordAutosaveEnabled(save_passwords);
            let _ = p.SetIsGeneralAutofillEnabled(autofill);
        }
    }

    pub fn clear(view: &WebView, what: Clear) {
        let Some(p) = profile(view).and_then(|p| p.cast::<ICoreWebView2Profile2>().ok()) else { return };
        let kinds = match what {
            Clear::Passwords => COREWEBVIEW2_BROWSING_DATA_KINDS_PASSWORD_AUTOSAVE,
            Clear::History => COREWEBVIEW2_BROWSING_DATA_KINDS_BROWSING_HISTORY,
        };
        let done = ClearBrowsingDataCompletedHandler::create(Box::new(|_| Ok(())));
        unsafe {
            let _ = p.ClearBrowsingData(kinds, &done);
        }
    }

    /// Корневой (главный) кадр, к которому относится кадр.
    fn root_frame_id(frame: ICoreWebView2FrameInfo) -> Option<u32> {
        let mut current = frame;
        for _ in 0..32 {
            let info = current.cast::<ICoreWebView2FrameInfo2>().ok()?;
            match unsafe { info.ParentFrameInfo() } {
                Ok(parent) => current = parent,
                Err(_) => {
                    let mut id = 0u32;
                    unsafe { info.FrameId(&mut id).ok()? };
                    return Some(id);
                }
            }
        }
        None
    }

    /// Память процессов страниц по главным кадрам. Асинхронно: `on_done` получает
    /// пары (главный кадр, байты) и память остальных процессов движка.
    pub fn frame_memory(view: &WebView, on_done: impl FnOnce(Vec<(u32, u64)>, u64) + 'static) {
        let env = unsafe {
            view.webview()
                .cast::<ICoreWebView2_2>()
                .and_then(|c| c.Environment())
                .and_then(|e| e.cast::<ICoreWebView2Environment13>())
        };
        let Ok(env) = env else { return };
        let handler = GetProcessExtendedInfosCompletedHandler::create(Box::new(move |_, collection| {
            let mut frames: Vec<(u32, u64)> = Vec::new();
            let mut other = 0u64;
            if let Some(collection) = collection {
                unsafe {
                    let mut count = 0u32;
                    let _ = collection.Count(&mut count);
                    for i in 0..count {
                        let Ok(ext) = collection.GetValueAtIndex(i) else { continue };
                        let Ok(info) = ext.ProcessInfo() else { continue };
                        let (mut pid, mut kind) = (0i32, COREWEBVIEW2_PROCESS_KIND::default());
                        if info.ProcessId(&mut pid).is_err() || info.Kind(&mut kind).is_err() {
                            continue;
                        }
                        let bytes = memory::private_working_set(pid as u32);
                        if kind != COREWEBVIEW2_PROCESS_KIND_RENDERER {
                            other += bytes;
                            continue;
                        }
                        let mut roots: Vec<u32> = Vec::new();
                        if let Ok(it) = ext.AssociatedFrameInfos().and_then(|f| f.GetIterator()) {
                            let mut has = BOOL::default();
                            while it.HasCurrent(&mut has).is_ok() && has.as_bool() {
                                if let Some(root) = it.GetCurrent().ok().and_then(root_frame_id) {
                                    if !roots.contains(&root) {
                                        roots.push(root);
                                    }
                                }
                                let mut next = BOOL::default();
                                if it.MoveNext(&mut next).is_err() || !next.as_bool() {
                                    break;
                                }
                            }
                        }
                        if roots.is_empty() {
                            other += bytes; // запасной процесс без страниц
                        } else {
                            let share = bytes / roots.len() as u64;
                            for root in roots {
                                match frames.iter_mut().find(|(id, _)| *id == root) {
                                    Some((_, b)) => *b += share,
                                    None => frames.push((root, share)),
                                }
                            }
                        }
                    }
                }
            }
            on_done(frames, other);
            Ok(())
        }));
        unsafe {
            let _ = env.GetProcessExtendedInfos(&handler);
        }
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
mod imp {
    use super::Clear;
    use wry::WebView;
    pub fn freeze(_: &WebView, _: bool) {}
    pub fn playing_audio(_: &WebView) -> bool {
        false
    }
    pub fn main_frame_id(_: &WebView) -> Option<u32> {
        None
    }
    pub fn configure_profile(_: &WebView, _: bool, _: bool) {}
    pub fn clear(_: &WebView, _: Clear) {}
    pub fn frame_memory(_: &WebView, _: impl FnOnce(Vec<(u32, u64)>, u64) + 'static) {}
}

#[cfg(not(windows))]
pub use imp::*;

#[allow(dead_code)]
fn _assert_types(_: &WebView) {}
