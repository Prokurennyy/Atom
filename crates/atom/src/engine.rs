//! Прямые вызовы движка WebView2 — то, чего нет в wry.
//!
//! - заморозка вкладки и урезание её памяти (лестница сна);
//! - играет ли вкладка звук;
//! - номер главного кадра вкладки — по нему память процессов делится по вкладкам;
//! - память по процессам с привязкой к кадрам;
//! - пароли, автозаполнение и очистка данных профиля;
//! - перехват запросов для блокировки рекламы;
//! - скрипт модулей, который можно заменить на лету;
//! - итог навигации (для отката «всегда HTTPS»);
//! - ссылки «в новой вкладке» открываются во вкладке Atom как настоящее окно сайта.

use std::{cell::RefCell, rc::Rc};
use wry::WebView;

/// Тип процесса движка.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ProcKind {
    Browser,
    Renderer,
    Gpu,
    Utility,
    Other,
}

/// Процесс движка и главные кадры (вкладки), которые он обслуживает.
#[derive(Debug, Clone)]
pub struct Proc {
    pub pid: u32,
    pub kind: ProcKind,
    pub roots: Vec<u32>,
}

/// Номер скрипта модулей в движке конкретной веб-панели (чтобы заменить или убрать).
#[derive(Clone, Default)]
pub struct ScriptSlot(Rc<RefCell<Option<String>>>);

/// Что очистить в профиле движка.
#[derive(Clone, Copy)]
pub enum Clear {
    Passwords,
    History,
}

#[cfg(windows)]
mod imp {
    use super::{Clear, Proc, ProcKind, ScriptSlot};
    use crate::memory;
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use webview2_com::{
        take_pwstr, AcceleratorKeyPressedEventHandler, AddScriptToExecuteOnDocumentCreatedCompletedHandler, BytesReceivedChangedEventHandler,
        ClearBrowsingDataCompletedHandler, DownloadStartingEventHandler, GetNonDefaultPermissionSettingsCompletedHandler,
        GetProcessExtendedInfosCompletedHandler, Microsoft::Web::WebView2::Win32::*, NavigationCompletedEventHandler, NewWindowRequestedEventHandler,
        PermissionRequestedEventHandler, SetPermissionStateCompletedHandler, StateChangedEventHandler, TrySuspendCompletedHandler,
        WebResourceRequestedEventHandler,
    };
    use windows::Win32::System::Com::IStream;
    use windows_core::{w, Interface, BOOL, HSTRING, PWSTR};

    /// Ставит скрипт, который движок выполняет в начале каждой страницы (и во вложенных
    /// рамках), вместо прежнего. Пустой — просто убирает прежний. Ждёт ответа движка,
    /// чтобы первая же страница новой вкладки получила скрипт.
    pub fn set_document_script(view: &WebView, js: &str, slot: &ScriptSlot) {
        let core = view.webview();
        if let Some(old) = slot.0.borrow_mut().take() {
            unsafe {
                let _ = core.RemoveScriptToExecuteOnDocumentCreated(&HSTRING::from(old));
            }
        }
        if js.is_empty() {
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let handler = AddScriptToExecuteOnDocumentCreatedCompletedHandler::create(Box::new(move |res, id| {
            let _ = tx.send(res.ok().map(|_| id));
            Ok(())
        }));
        let added = unsafe { core.AddScriptToExecuteOnDocumentCreated(&HSTRING::from(js), &handler).is_ok() };
        if added {
            if let Ok(Some(id)) = webview2_com::wait_with_pump(rx) {
                *slot.0.borrow_mut() = Some(id);
            }
        }
    }

    /// Горячие клавиши браузера на уровне движка: срабатывают и при фокусе во вложенной
    /// рамке, а сайт не может их подделать. `decide(клавиша, ctrl, shift, alt, повтор)`
    /// возвращает «обработано» — тогда страница это нажатие не получит.
    pub fn on_accelerator(view: &WebView, decide: impl Fn(u32, bool, bool, bool, bool) -> bool + 'static) {
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState;
        use wry::WebViewExtWindows;
        let handler = AcceleratorKeyPressedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            unsafe {
                let mut kind = COREWEBVIEW2_KEY_EVENT_KIND::default();
                args.KeyEventKind(&mut kind)?;
                if kind != COREWEBVIEW2_KEY_EVENT_KIND_KEY_DOWN && kind != COREWEBVIEW2_KEY_EVENT_KIND_SYSTEM_KEY_DOWN {
                    return Ok(());
                }
                let mut vk = 0u32;
                args.VirtualKey(&mut vk)?;
                let mut status = COREWEBVIEW2_PHYSICAL_KEY_STATUS::default();
                let repeat = args.PhysicalKeyStatus(&mut status).is_ok() && status.WasKeyDown.as_bool();
                let down = |k: i32| GetKeyState(k) < 0;
                if decide(vk, down(0x11), down(0x10), down(0x12), repeat) {
                    args.SetHandled(true)?;
                }
            }
            Ok(())
        }));
        let mut token = 0i64;
        unsafe {
            let _ = view.controller().add_AcceleratorKeyPressed(&handler, &mut token);
        }
    }

    /// Тип запроса в терминах списков фильтров.
    fn request_kind(ctx: COREWEBVIEW2_WEB_RESOURCE_CONTEXT) -> &'static str {
        match ctx {
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_DOCUMENT => "document",
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_STYLESHEET => "stylesheet",
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_IMAGE => "image",
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_MEDIA => "media",
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FONT => "font",
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_SCRIPT => "script",
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_XML_HTTP_REQUEST | COREWEBVIEW2_WEB_RESOURCE_CONTEXT_FETCH => "xmlhttprequest",
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_PING => "ping",
            COREWEBVIEW2_WEB_RESOURCE_CONTEXT_WEBSOCKET => "websocket",
            _ => "other",
        }
    }

    /// Подключает решатель «блокировать ли запрос» (адрес, тип, адрес страницы).
    /// Сам по себе ничего не перехватывает: перехват включает `set_blocking`.
    pub fn install_blocker(view: &WebView, decide: impl Fn(&str, &'static str, &str) -> bool + 'static) {
        let handler = WebResourceRequestedEventHandler::create(Box::new(move |sender, args| {
            let (Some(sender), Some(args)) = (sender, args) else { return Ok(()) };
            unsafe {
                let request = args.Request()?;
                let mut uri = PWSTR::null();
                request.Uri(&mut uri)?;
                let uri = take_pwstr(uri);
                let mut ctx = COREWEBVIEW2_WEB_RESOURCE_CONTEXT::default();
                args.ResourceContext(&mut ctx)?;
                let mut src = PWSTR::null();
                let source = if sender.Source(&mut src).is_ok() { take_pwstr(src) } else { String::new() };
                if decide(&uri, request_kind(ctx), &source) {
                    let env = sender.cast::<ICoreWebView2_2>()?.Environment()?;
                    let response = env.CreateWebResourceResponse(None::<&IStream>, 403, w!("Blocked"), w!(""))?;
                    args.SetResponse(&response)?;
                }
            }
            Ok(())
        }));
        let mut token = 0i64;
        unsafe {
            let _ = view.webview().add_WebResourceRequested(&handler, &mut token);
        }
    }

    /// Включает или снимает перехват всех запросов страницы (и её рамок).
    pub fn set_blocking(view: &WebView, on: bool) {
        let core = view.webview();
        let all = COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL;
        let kinds = COREWEBVIEW2_WEB_RESOURCE_REQUEST_SOURCE_KINDS_ALL;
        unsafe {
            match core.cast::<ICoreWebView2_22>() {
                Ok(c) => {
                    let _ = c.RemoveWebResourceRequestedFilterWithRequestSourceKinds(w!("*"), all, kinds);
                    if on {
                        let _ = c.AddWebResourceRequestedFilterWithRequestSourceKinds(w!("*"), all, kinds);
                    }
                }
                Err(_) => {
                    let _ = core.RemoveWebResourceRequestedFilter(w!("*"), all);
                    if on {
                        let _ = core.AddWebResourceRequestedFilter(w!("*"), all);
                    }
                }
            }
        }
    }

    /// Сообщает об окончании каждой навигации главного кадра: успех и «отменена ли».
    /// Запрос сайта открыть новое окно (ссылка target=_blank, window.open). Движок ждёт
    /// ответа, пока Atom не создаст вкладку: `finish_popup` отдаёт ему её панель, и переход
    /// идёт как в Chrome — с Referer, связью с открывшей страницей и данными формы.
    pub struct Popup {
        args: ICoreWebView2NewWindowRequestedEventArgs,
        deferral: ICoreWebView2Deferral,
        pub url: String,
    }

    pub fn on_new_window(view: &WebView, f: impl Fn(Popup) + 'static) {
        let handler = NewWindowRequestedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            unsafe {
                let mut uri = PWSTR::null();
                args.Uri(&mut uri)?;
                let url = take_pwstr(uri);
                let deferral = args.GetDeferral()?;
                f(Popup { args, deferral, url });
            }
            Ok(())
        }));
        let mut token = 0i64;
        unsafe {
            let _ = view.webview().add_NewWindowRequested(&handler, &mut token);
        }
    }

    /// Ответ на запрос окна: `Some` — переход откроется в этой (ещё пустой) панели, `None` — отказ.
    pub fn finish_popup(popup: Popup, into: Option<&WebView>) {
        unsafe {
            let _ = popup.args.SetHandled(true);
            if let Some(view) = into {
                let _ = popup.args.SetNewWindow(&view.webview());
            }
            let _ = popup.deferral.Complete();
        }
    }

    /// Сайт просит разрешение (камера, микрофон, геолокация, уведомления…). Движок ждёт
    /// ответа (`finish_permission`): своего окна у движка нет, решает человек в окне Atom.
    pub struct PermissionAsk {
        args: ICoreWebView2PermissionRequestedEventArgs,
        deferral: ICoreWebView2Deferral,
        /// Адрес кадра, который просит (может быть вложенная рамка).
        pub uri: String,
        /// Вид разрешения: значение `COREWEBVIEW2_PERMISSION_KIND`.
        pub kind: i32,
        /// Запрос после действия человека на странице (нажатие), а не сам по себе.
        pub user_initiated: bool,
    }

    pub fn on_permission(view: &WebView, f: impl Fn(PermissionAsk) + 'static) {
        let handler = PermissionRequestedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            unsafe {
                let mut uri = PWSTR::null();
                args.Uri(&mut uri)?;
                let uri = take_pwstr(uri);
                let mut kind = COREWEBVIEW2_PERMISSION_KIND::default();
                args.PermissionKind(&mut kind)?;
                let mut user = BOOL::default();
                let _ = args.IsUserInitiated(&mut user);
                let deferral = args.GetDeferral()?;
                f(PermissionAsk { args, deferral, uri, kind: kind.0, user_initiated: user.as_bool() });
            }
            Ok(())
        }));
        let mut token = 0i64;
        unsafe {
            let _ = view.webview().add_PermissionRequested(&handler, &mut token);
        }
    }

    /// Ответ на запрос. `remember` — движок сохранит решение для этого сайта в профиле
    /// (видно и сбрасывается в настройках Atom); иначе спросит снова в следующий раз.
    pub fn finish_permission(ask: PermissionAsk, allow: bool, remember: bool) {
        unsafe {
            let state = if allow { COREWEBVIEW2_PERMISSION_STATE_ALLOW } else { COREWEBVIEW2_PERMISSION_STATE_DENY };
            if let Ok(a3) = ask.args.cast::<ICoreWebView2PermissionRequestedEventArgs3>() {
                let _ = a3.SetSavesInProfile(remember);
            }
            if let Ok(a2) = ask.args.cast::<ICoreWebView2PermissionRequestedEventArgs2>() {
                let _ = a2.SetHandled(true); // решение и для вложенных рамок, без окна движка
            }
            let _ = ask.args.SetState(state);
            let _ = ask.deferral.Complete();
        }
    }

    /// Не вмешиваться: решение движка по умолчанию.
    pub fn finish_permission_default(ask: PermissionAsk) {
        unsafe {
            let _ = ask.deferral.Complete();
        }
    }

    /// Сохранённые в профиле решения: (вид, источник, разрешено ли).
    pub fn list_permissions(view: &WebView, done: impl FnOnce(Vec<(i32, String, bool)>) + 'static) {
        let Some(p) = profile(view).and_then(|p| p.cast::<ICoreWebView2Profile4>().ok()) else {
            done(Vec::new());
            return;
        };
        let done = std::cell::RefCell::new(Some(done));
        let handler = GetNonDefaultPermissionSettingsCompletedHandler::create(Box::new(move |res, list| {
            let mut out = Vec::new();
            if let (true, Some(list)) = (res.is_ok(), list) {
                unsafe {
                    let mut n = 0u32;
                    let _ = list.Count(&mut n);
                    for i in 0..n {
                        let Ok(s) = list.GetValueAtIndex(i) else { continue };
                        let mut kind = COREWEBVIEW2_PERMISSION_KIND::default();
                        let mut origin = PWSTR::null();
                        let mut state = COREWEBVIEW2_PERMISSION_STATE::default();
                        if s.PermissionKind(&mut kind).is_ok() && s.PermissionOrigin(&mut origin).is_ok() && s.PermissionState(&mut state).is_ok() {
                            out.push((kind.0, take_pwstr(origin), state == COREWEBVIEW2_PERMISSION_STATE_ALLOW));
                        }
                    }
                }
            }
            if let Some(done) = done.borrow_mut().take() {
                done(out);
            }
            Ok(())
        }));
        unsafe {
            let _ = p.GetNonDefaultPermissionSettings(&handler);
        }
    }

    /// Забыть решение: сайт снова спросит. `done` — после того, как движок применил.
    pub fn reset_permission(view: &WebView, kind: i32, origin: &str, done: impl FnOnce() + 'static) {
        let Some(p) = profile(view).and_then(|p| p.cast::<ICoreWebView2Profile4>().ok()) else {
            done();
            return;
        };
        let done = std::cell::RefCell::new(Some(done));
        let handler = SetPermissionStateCompletedHandler::create(Box::new(move |_| {
            if let Some(done) = done.borrow_mut().take() {
                done();
            }
            Ok(())
        }));
        unsafe {
            let _ = p.SetPermissionState(COREWEBVIEW2_PERMISSION_KIND(kind), &HSTRING::from(origin), COREWEBVIEW2_PERMISSION_STATE_DEFAULT, &handler);
        }
    }

    /// Сайт начинает загрузку. Движок ждёт ответа (`finish_download` или `cancel_download`):
    /// до этого файл не сохраняется — Atom успевает спросить подтверждение и место.
    pub struct DownloadAsk {
        args: ICoreWebView2DownloadStartingEventArgs,
        deferral: ICoreWebView2Deferral,
        pub url: String,
        /// Куда движок сохранил бы файл (папка «Загрузки» + имя с сайта).
        pub path: PathBuf,
        /// Размер, если сайт его сообщил.
        pub total: Option<u64>,
    }

    /// Что происходит с принятой загрузкой.
    pub enum DownloadEvent {
        Progress(u64, Option<u64>),
        Done(bool, Option<PathBuf>),
    }

    /// Идущая загрузка: её можно отменить из окна загрузок.
    pub struct DownloadHandle(ICoreWebView2DownloadOperation);

    impl DownloadHandle {
        pub fn cancel(&self) {
            unsafe {
                let _ = self.0.Cancel();
            }
        }

        /// Сколько получено, сколько всего (0 — неизвестно) и идёт ли ещё загрузка.
        pub fn progress(&self) -> (u64, u64, bool) {
            unsafe {
                let (mut got, mut total) = (0i64, 0i64);
                let mut state = COREWEBVIEW2_DOWNLOAD_STATE::default();
                let _ = self.0.BytesReceived(&mut got);
                let _ = self.0.TotalBytesToReceive(&mut total);
                let _ = self.0.State(&mut state);
                (got.max(0) as u64, total.max(0) as u64, state == COREWEBVIEW2_DOWNLOAD_STATE_IN_PROGRESS)
            }
        }
    }

    pub fn on_download_starting(view: &WebView, f: impl Fn(DownloadAsk) + 'static) {
        let Ok(webview4) = view.webview().cast::<ICoreWebView2_4>() else { return };
        let handler = DownloadStartingEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            unsafe {
                let op = args.DownloadOperation()?;
                let mut uri = PWSTR::null();
                op.Uri(&mut uri)?;
                let url = take_pwstr(uri);
                let mut path = PWSTR::null();
                args.ResultFilePath(&mut path)?;
                let path = PathBuf::from(take_pwstr(path));
                let mut total = 0i64;
                let _ = op.TotalBytesToReceive(&mut total);
                let deferral = args.GetDeferral()?;
                f(DownloadAsk { args, deferral, url, path, total: (total > 0).then_some(total as u64) });
            }
            Ok(())
        }));
        let mut token = 0i64;
        unsafe {
            let _ = webview4.add_DownloadStarting(&handler, &mut token);
        }
    }

    /// Окно загрузок движка. Нужно, когда SmartScreen задержал файл: решение
    /// «Сохранить» или «Удалить» по его предупреждению есть только там.
    pub fn open_download_dialog(view: &WebView) {
        if let Ok(w) = view.webview().cast::<ICoreWebView2_9>() {
            unsafe {
                let _ = w.OpenDefaultDownloadDialog();
            }
        }
    }

    /// Отказ: файл не сохраняется.
    pub fn cancel_download(ask: DownloadAsk) {
        unsafe {
            let _ = ask.args.SetCancel(true);
            let _ = ask.deferral.Complete();
        }
    }

    /// Принять загрузку в `path`. Ход и итог приходят в `on` (ход — не чаще 4 раз в секунду).
    pub fn finish_download(ask: DownloadAsk, path: &Path, on: impl Fn(DownloadEvent) + 'static) -> Option<DownloadHandle> {
        unsafe {
            let op = ask.args.DownloadOperation().ok();
            let _ = ask.args.SetResultFilePath(&HSTRING::from(path.as_os_str()));
            let _ = ask.args.SetHandled(true); // своё окно загрузок вместо окна движка
            let handle = op.map(|op| {
                let on = std::rc::Rc::new(on);
                let last = std::rc::Rc::new(std::cell::Cell::new(None::<std::time::Instant>));
                let on_bytes = on.clone();
                let mut token = 0i64;
                let _ = op.add_BytesReceivedChanged(
                    &BytesReceivedChangedEventHandler::create(Box::new(move |op, _| {
                        let Some(op) = op else { return Ok(()) };
                        let (mut got, mut total) = (0i64, 0i64);
                        op.BytesReceived(&mut got)?;
                        let _ = op.TotalBytesToReceive(&mut total);
                        // Последнее событие (всё получено) не пропускаем: по нему видно задержку SmartScreen.
                        let now = std::time::Instant::now();
                        let all = total > 0 && got >= total;
                        if !all && last.get().is_some_and(|t| now.duration_since(t) < Duration::from_millis(250)) {
                            return Ok(());
                        }
                        last.set(Some(now));
                        on_bytes(DownloadEvent::Progress(got.max(0) as u64, (total > 0).then_some(total as u64)));
                        Ok(())
                    })),
                    &mut token,
                );
                let _ = op.add_StateChanged(
                    &StateChangedEventHandler::create(Box::new(move |op, _| {
                        let Some(op) = op else { return Ok(()) };
                        let mut state = COREWEBVIEW2_DOWNLOAD_STATE::default();
                        op.State(&mut state)?;
                        let mut reason = COREWEBVIEW2_DOWNLOAD_INTERRUPT_REASON::default();
                        let _ = op.InterruptReason(&mut reason);
                        crate::testhooks::log(&format!("download-state state={} reason={}", state.0, reason.0));
                        if state != COREWEBVIEW2_DOWNLOAD_STATE_IN_PROGRESS {
                            let ok = state == COREWEBVIEW2_DOWNLOAD_STATE_COMPLETED;
                            let mut p = PWSTR::null();
                            let path = op.ResultFilePath(&mut p).ok().map(|_| PathBuf::from(take_pwstr(p)));
                            on(DownloadEvent::Done(ok, path));
                        }
                        Ok(())
                    })),
                    &mut token,
                );
                DownloadHandle(op)
            });
            let _ = ask.deferral.Complete();
            handle
        }
    }

    pub fn on_navigation_completed(view: &WebView, done: impl Fn(bool, bool) + 'static) {
        let handler = NavigationCompletedEventHandler::create(Box::new(move |_, args| {
            if let Some(args) = args {
                unsafe {
                    let mut ok = BOOL::default();
                    let _ = args.IsSuccess(&mut ok);
                    let mut status = COREWEBVIEW2_WEB_ERROR_STATUS::default();
                    let _ = args.WebErrorStatus(&mut status);
                    done(ok.as_bool(), status == COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED);
                }
            }
            Ok(())
        }));
        let mut token = 0i64;
        unsafe {
            let _ = view.webview().add_NavigationCompleted(&handler, &mut token);
        }
    }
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

    /// Процессы движка: номер, тип и главные кадры, которые обслуживает процесс страниц.
    /// Асинхронно: движок отвечает через мгновение.
    pub fn processes(view: &WebView, on_done: impl FnOnce(Vec<Proc>) + 'static) {
        processes_opts(view, 3, on_done)
    }

    /// То же с уровнем обхода кадров (для поиска причины сбоя):
    /// 0 — без кадров, 1 — только перебор списка, 2 — номер каждого кадра, 3 — до главного кадра.
    pub fn processes_opts(view: &WebView, walk: u8, on_done: impl FnOnce(Vec<Proc>) + 'static) {
        let env = unsafe { view.webview().cast::<ICoreWebView2_2>().and_then(|c| c.Environment()).and_then(|e| e.cast::<ICoreWebView2Environment13>()) };
        let Ok(env) = env else { return };
        let handler = GetProcessExtendedInfosCompletedHandler::create(Box::new(move |_, collection| {
            let mut out: Vec<Proc> = Vec::new();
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
                        let kind = match kind {
                            COREWEBVIEW2_PROCESS_KIND_BROWSER => ProcKind::Browser,
                            COREWEBVIEW2_PROCESS_KIND_RENDERER => ProcKind::Renderer,
                            COREWEBVIEW2_PROCESS_KIND_GPU => ProcKind::Gpu,
                            COREWEBVIEW2_PROCESS_KIND_UTILITY => ProcKind::Utility,
                            _ => ProcKind::Other,
                        };
                        let mut roots: Vec<u32> = Vec::new();
                        if kind == ProcKind::Renderer && walk > 0 {
                            // Коллекцию держим живой до конца перебора: итератор движка
                            // не владеет ею, и после её освобождения он читает чужую память (K2).
                            let frames = ext.AssociatedFrameInfos().ok();
                            if let Some(it) = frames.as_ref().and_then(|f| f.GetIterator().ok()) {
                                let mut has = BOOL::default();
                                while it.HasCurrent(&mut has).is_ok() && has.as_bool() {
                                    let frame = it.GetCurrent().ok();
                                    let root = match walk {
                                        1 => None,
                                        2 => frame.and_then(|f| f.cast::<ICoreWebView2FrameInfo2>().ok()).and_then(|f| {
                                            let mut id = 0u32;
                                            f.FrameId(&mut id).ok().map(|_| id)
                                        }),
                                        _ => frame.and_then(root_frame_id),
                                    };
                                    if let Some(root) = root {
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
                        }
                        out.push(Proc { pid: pid as u32, kind, roots });
                    }
                }
            }
            on_done(out);
            Ok(())
        }));
        unsafe {
            let _ = env.GetProcessExtendedInfos(&handler);
        }
    }

    /// Память процессов страниц по главным кадрам. Асинхронно: `on_done` получает
    /// пары (главный кадр, байты) и память остальных процессов движка.
    pub fn frame_memory(view: &WebView, on_done: impl FnOnce(Vec<(u32, u64)>, u64) + 'static) {
        processes(view, move |procs| {
            let mut frames: Vec<(u32, u64)> = Vec::new();
            let mut other = 0u64;
            for p in procs {
                let bytes = memory::private_working_set(p.pid);
                if p.kind != ProcKind::Renderer || p.roots.is_empty() {
                    other += bytes; // движок, видеокарта, служебные и запасной процесс без страниц
                    continue;
                }
                let share = bytes / p.roots.len() as u64;
                for root in p.roots {
                    match frames.iter_mut().find(|(id, _)| *id == root) {
                        Some((_, b)) => *b += share,
                        None => frames.push((root, share)),
                    }
                }
            }
            on_done(frames, other);
        });
    }
}

#[cfg(windows)]
pub use imp::*;

#[cfg(not(windows))]
mod imp {
    use super::{Clear, Proc, ScriptSlot};
    use std::path::{Path, PathBuf};
    use wry::WebView;
    pub fn processes(_: &WebView, _: impl FnOnce(Vec<Proc>) + 'static) {}
    pub fn processes_opts(_: &WebView, _: u8, _: impl FnOnce(Vec<Proc>) + 'static) {}
    pub fn set_document_script(_: &WebView, _: &str, _: &ScriptSlot) {}
    pub fn install_blocker(_: &WebView, _: impl Fn(&str, &'static str, &str) -> bool + 'static) {}
    pub fn on_accelerator(_: &WebView, _: impl Fn(u32, bool, bool, bool, bool) -> bool + 'static) {}
    pub fn set_blocking(_: &WebView, _: bool) {}
    pub fn on_navigation_completed(_: &WebView, _: impl Fn(bool, bool) + 'static) {}
    pub struct Popup {
        pub url: String,
    }
    pub fn on_new_window(_: &WebView, _: impl Fn(Popup) + 'static) {}
    pub fn finish_popup(_: Popup, _: Option<&WebView>) {}
    pub struct DownloadAsk {
        pub url: String,
        pub path: PathBuf,
        pub total: Option<u64>,
    }
    pub enum DownloadEvent {
        Progress(u64, Option<u64>),
        Done(bool, Option<PathBuf>),
    }
    pub struct DownloadHandle;
    impl DownloadHandle {
        pub fn cancel(&self) {}
        pub fn progress(&self) -> (u64, u64, bool) {
            (0, 0, false)
        }
    }
    pub fn on_download_starting(_: &WebView, _: impl Fn(DownloadAsk) + 'static) {}
    pub struct PermissionAsk {
        pub uri: String,
        pub kind: i32,
        pub user_initiated: bool,
    }
    pub fn on_permission(_: &WebView, _: impl Fn(PermissionAsk) + 'static) {}
    pub fn finish_permission(_: PermissionAsk, _: bool, _: bool) {}
    pub fn finish_permission_default(_: PermissionAsk) {}
    pub fn list_permissions(_: &WebView, done: impl FnOnce(Vec<(i32, String, bool)>) + 'static) {
        done(Vec::new())
    }
    pub fn reset_permission(_: &WebView, _: i32, _: &str, done: impl FnOnce() + 'static) {
        done()
    }
    pub fn cancel_download(_: DownloadAsk) {}
    pub fn open_download_dialog(_: &WebView) {}
    pub fn finish_download(_: DownloadAsk, _: &Path, _: impl Fn(DownloadEvent) + 'static) -> Option<DownloadHandle> {
        None
    }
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
