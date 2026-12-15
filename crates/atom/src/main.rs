//! Atom — лёгкий браузер на Rust.
//!
//! Окно делится на две части, каждая — своя веб-панель WebView2:
//! - сверху панель адреса (`ui/bar.html`);
//! - ниже страница: сайт или внутренняя страница Atom (`pages.rs`).
//!
//! Команды от наших страниц приходят как `ТОКЕН|команда|аргумент`. Rust выполняет их,
//! только если совпал токен (он новый при каждом запуске) и отправитель — сама панель
//! адреса или внутренняя страница `https://atom.localhost/…`. Обычный сайт может прислать
//! только безобидные сигналы без данных (`!nav`, `!key|…`), см. `pages::PAGE_SCRIPT`.

// В релизе не показываем окно консоли.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod fatal;
mod memory;
mod pages;
mod updater;

use atom_core::{
    omnibox,
    settings::{SearchEngine, Settings},
};
use std::{
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};
use tao::{
    dpi::LogicalSize,
    event::{Event, StartCause, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy},
    window::{Window, WindowBuilder},
};
use wry::{
    dpi::{LogicalPosition, LogicalSize as ViewSize},
    NewWindowResponse, PageLoadEvent, Rect, Theme, WebContext, WebView, WebViewBuilder,
};

const BAR_HEIGHT: f64 = 52.0;

/// События от веб-панелей в главный цикл.
enum UserEvent {
    /// Сообщение от страницы. `trusted` — отправитель наша страница, а не сайт.
    Message { trusted: bool, text: String },
    /// Страница загрузилась: обновить адресную строку.
    PageLoaded,
    /// Сменился заголовок страницы.
    Title(String),
    /// Сайт хочет открыть новое окно — пока вкладок нет, открываем здесь же.
    OpenHere(String),
    /// Проверка обновлений закончилась: время проверки, что нашли, вручную ли.
    UpdateChecked(Option<u64>, Option<updater::Found>, bool),
}

/// Всё, что нужно обработчику команд.
struct App {
    window: Window,
    bar: WebView,
    content: WebView,
    token: String,
    settings: Arc<RwLock<Settings>>,
    hidden: bool,
    update: Option<updater::Found>,
    proxy: EventLoopProxy<UserEvent>,
    /// Нужен, чтобы создавать новые веб-панели (окно памяти) с той же папкой данных.
    context: WebContext,
    /// Окно памяти: создаётся по клику и уничтожается при закрытии (правило 2).
    mem_popup: Option<WebView>,
    /// Когда следующий раз обновить счётчик памяти.
    next_mem_poll: Instant,
}

fn main() {
    fatal::install_panic_hook();
    if let Err(err) = run() {
        fatal::show_startup_error(&err.to_string());
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    // После «Перезапустить» даём старому движку закрыться: с другими аргументами
    // новый не запустится, пока жив старый.
    if std::env::args().any(|a| a == "--restarted") {
        std::thread::sleep(std::time::Duration::from_millis(1500));
    }
    let token = pages::new_token();
    let settings = Arc::new(RwLock::new(Settings::load()));
    let (browser_args, content_theme) = {
        let s = settings.read().map(|s| s.clone()).unwrap_or_default();
        (s.browser_args(), site_theme(s.dark_mode()))
    };
    let _ = pages::STARTED_ARGS.set(browser_args.clone());
    let first_run = settings.read().map(|s| s.is_first_run()).unwrap_or(true);

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let window = WindowBuilder::new()
        .with_title("Atom")
        .with_window_icon(window_icon())
        .with_inner_size(LogicalSize::new(1280.0, 800.0))
        .with_min_inner_size(LogicalSize::new(480.0, 320.0))
        .build(&event_loop)?;
    let (width, height) = logical_size(&window);

    // Данные движка (cookie, кэш) — в %LOCALAPPDATA%\Atom\WebView2, а не рядом с exe:
    // в папку с программой может не быть прав на запись.
    let mut context = WebContext::new(Some(Settings::dir().join("WebView2")));

    let bar_proxy = event_loop.create_proxy();
    let bar = windows_options(WebViewBuilder::new_with_web_context(&mut context), &browser_args, Theme::Dark)
        .with_bounds(bar_bounds(width))
        .with_html(pages::bar(&token, settings.read().map(|s| s.ui_language().to_string()).unwrap_or_default().as_str()))
        .with_background_color((18, 18, 18, 255))
        .with_ipc_handler(move |req| {
            let _ = bar_proxy.send_event(UserEvent::Message { trusted: true, text: req.into_body() });
        })
        .build_as_child(&window)?;

    let (serve_token, serve_settings) = (token.clone(), settings.clone());
    let ipc_proxy = event_loop.create_proxy();
    let load_proxy = event_loop.create_proxy();
    let title_proxy = event_loop.create_proxy();
    let open_proxy = event_loop.create_proxy();
    let content = windows_options(WebViewBuilder::new_with_web_context(&mut context), &browser_args, content_theme)
        .with_bounds(content_bounds(width, height))
        .with_background_color((10, 10, 10, 255)) // без белой вспышки до загрузки
        .with_custom_protocol("atom".into(), move |_id, req| {
            pages::serve(&req, &serve_token, &serve_settings)
        })
        .with_url(if first_run { pages::WELCOME_URL } else { pages::START_URL })
        .with_initialization_script_for_main_only(pages::PAGE_SCRIPT, true)
        .with_ipc_handler(move |req| {
            // Адрес отправителя сообщает сам движок, сайт его подделать не может.
            let trusted = req.uri().to_string().starts_with(pages::ORIGIN);
            let _ = ipc_proxy.send_event(UserEvent::Message { trusted, text: req.into_body() });
        })
        .with_on_page_load_handler(move |event, _url| {
            if let PageLoadEvent::Finished = event {
                let _ = load_proxy.send_event(UserEvent::PageLoaded);
            }
        })
        .with_document_title_changed_handler(move |title| {
            let _ = title_proxy.send_event(UserEvent::Title(title));
        })
        .with_new_window_req_handler(move |url, _features| {
            let _ = open_proxy.send_event(UserEvent::OpenHere(url));
            NewWindowResponse::Deny
        })
        .build_as_child(&window)?;

    let proxy = event_loop.create_proxy();
    let mut app = App {
        window,
        bar,
        content,
        token,
        settings,
        hidden: false,
        update: None,
        proxy,
        context,
        mem_popup: None,
        next_mem_poll: Instant::now() + Duration::from_secs(2),
    };

    // Автообновление: один раз при запуске и не чаще раза в сутки (правило 3).
    let due = app
        .settings
        .read()
        .map(|s| s.auto_update && atom_core::update::is_due(s.last_update_check, updater::now()))
        .unwrap_or(false);
    if due && updater::VERSION != "0.0.0-dev" {
        app.check_updates(false);
    }

    event_loop.run(move |event, _, control_flow| {
        // Правило 3: ждём событий, а не крутим цикл. В простое — 0% процессора.
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                *control_flow = ControlFlow::Exit;
            }
            Event::WindowEvent { event: WindowEvent::Resized(_), .. }
            | Event::WindowEvent { event: WindowEvent::ScaleFactorChanged { .. }, .. } => app.on_resize(),
            Event::UserEvent(UserEvent::Message { trusted, text }) => app.on_message(trusted, &text),
            Event::UserEvent(UserEvent::PageLoaded) => app.sync_address(),
            Event::UserEvent(UserEvent::Title(title)) => app.on_title(&title),
            Event::UserEvent(UserEvent::OpenHere(url)) => app.open_here(&url),
            Event::UserEvent(UserEvent::UpdateChecked(checked, found, manual)) => app.on_update_checked(checked, found, manual),
            Event::NewEvents(StartCause::ResumeTimeReached { .. }) => app.poll_memory(),
            _ => {}
        }
        if *control_flow != ControlFlow::Exit {
            *control_flow = app.control_flow();
        }
    });
}

impl App {
    fn on_resize(&mut self) {
        // Окно памяти привязано к углу — при изменении размера просто закрываем.
        self.close_memory();
        // Свёрнутое окно: прячем веб-панели. Движок перестаёт их рисовать и замедляет
        // таймеры страниц, а звук продолжает играть (правило 3).
        let minimized = self.window.is_minimized();
        if minimized != self.hidden {
            self.hidden = minimized;
            if !minimized {
                self.next_mem_poll = Instant::now(); // сразу свежая цифра после разворачивания
            }
            let _ = self.bar.set_visible(!minimized);
            let _ = self.content.set_visible(!minimized);
            background_mode(&[&self.bar, &self.content], minimized);
        }
        if !minimized {
            let (w, h) = logical_size(&self.window);
            let _ = self.bar.set_bounds(bar_bounds(w));
            let _ = self.content.set_bounds(content_bounds(w, h));
        }
    }

    fn on_message(&mut self, trusted: bool, text: &str) {
        // Сигналы без данных — от любой страницы. Выполнить их безопасно.
        if let Some(signal) = text.strip_prefix('!') {
            match signal {
                "nav" => self.sync_address(),
                "key|focus" => self.focus_address(),
                "key|home" => self.go_home(),
                _ => {}
            }
            return;
        }

        // Команды — только от наших страниц и только с верным токеном.
        let mut parts = text.splitn(3, '|');
        if !trusted || parts.next() != Some(self.token.as_str()) {
            return;
        }
        let cmd = parts.next().unwrap_or("");
        let arg = parts.next().unwrap_or("");
        match cmd {
            "go" => {
                let engine = self.settings.read().map(|s| s.engine()).unwrap_or_default();
                if let Some(url) = omnibox::resolve(arg, engine) {
                    let _ = self.content.load_url(&url);
                    let _ = self.content.focus();
                }
            }
            "back" => {
                let _ = self.content.go_back();
            }
            "forward" => {
                let _ = self.content.go_forward();
            }
            "reload" => {
                let _ = self.content.reload();
            }
            "home" => self.go_home(),
            "ready" => {
                // Панель (пере)загрузилась: адрес и кнопка обновления.
                self.sync_address();
                self.show_update_button();
            }
            "settings" => {
                let _ = self.content.load_url(pages::SETTINGS_URL);
            }
            "set" => self.set_option(arg),
            "check_update" => self.check_updates(true),
            "mem" => {
                if self.mem_popup.is_some() {
                    self.close_memory();
                } else {
                    self.open_memory();
                }
            }
            "mem_ready" => self.poll_memory(),
            "mem_close" => self.close_memory(),
            "restart" => {
                if let Ok(exe) = std::env::current_exe() {
                    if std::process::Command::new(exe).arg("--restarted").spawn().is_ok() {
                        std::process::exit(0);
                    }
                }
            }
            "open_data" => {
                let dir = Settings::dir();
                let _ = std::fs::create_dir_all(&dir);
                let _ = std::process::Command::new("explorer.exe").arg(dir).spawn();
            }
            "update" => {
                if let Some(updater::Found::Ready { installer, .. }) = &self.update {
                    if updater::install(installer).is_ok() {
                        // Закрываемся, установщик заменит файлы и запустит Atom снова.
                        std::process::exit(0);
                    }
                } else if let Some(updater::Found::Available { page, .. }) = &self.update {
                    let _ = self.content.load_url(page);
                }
            }
            "engine" => {
                if let Some(engine) = SearchEngine::from_id(arg) {
                    if let Ok(mut s) = self.settings.write() {
                        s.search_engine = Some(engine);
                        let _ = s.save();
                    }
                    let _ = self.content.load_url(pages::START_URL);
                }
            }
            _ => {}
        }
    }

    /// Изменение настройки со страницы настроек: `ключ=значение`.
    fn set_option(&mut self, arg: &str) {
        let (key, value) = arg.split_once('=').unwrap_or((arg, ""));
        let mut language_changed = false;
        let mut dark_changed = false;
        if let Ok(mut s) = self.settings.write() {
            match key {
                "dark_sites" if matches!(value, "off" | "native" | "all") => {
                    s.dark_sites = value.to_string();
                    dark_changed = true;
                }
                "no_autoplay" => s.no_autoplay = value == "true",
                "reduce_motion" => s.reduce_motion = value == "true",
                "mem_counter" => s.mem_counter = value == "true",
                "engine" => match SearchEngine::from_id(value) {
                    Some(engine) => s.search_engine = Some(engine),
                    None => return,
                },
                "language" => {
                    s.language = matches!(value, "ru" | "uk" | "en").then(|| value.to_string());
                    language_changed = true;
                }
                "auto_update" => s.auto_update = value == "true",
                _ => return,
            }
            let _ = s.save();
        }
        if key == "mem_counter" {
            self.next_mem_poll = Instant::now();
            if value != "true" {
                let _ = self.bar.evaluate_script("window.atom && atom.setMemory(null)");
                self.close_memory();
            }
        }
        if let Ok(s) = self.settings.read() {
            if dark_changed {
                // «Выкл» и «Где есть своя» применяются сразу, «Все сайты» — после перезапуска.
                set_site_theme(&self.content, s.dark_mode());
            }
            let needed = pages::restart_needed(&s);
            let _ = self.content.evaluate_script(&format!("window.atomRestartNeeded && atomRestartNeeded({needed})"));
        }
        if language_changed {
            // Перерисовать панель и текущую страницу на новом языке.
            let _ = self.bar.load_html(&pages::bar(&self.token, &self.language()));
            let _ = self.content.reload();
        }
    }

    /// Ждём событий; пока включён счётчик памяти и окно открыто — просыпаемся
    /// к следующему замеру. Свёрнутый Atom только ждёт (правило 3).
    fn control_flow(&self) -> ControlFlow {
        if self.mem_counter_on() && !self.hidden {
            ControlFlow::WaitUntil(self.next_mem_poll)
        } else {
            ControlFlow::Wait
        }
    }

    fn mem_counter_on(&self) -> bool {
        self.settings.read().map(|s| s.mem_counter).unwrap_or(false)
    }

    fn poll_memory(&mut self) {
        let interval = if self.mem_popup.is_some() { 1 } else { 5 };
        self.next_mem_poll = Instant::now() + Duration::from_secs(interval);
        if !self.mem_counter_on() {
            let _ = self.bar.evaluate_script("window.atom && atom.setMemory(null)");
            return;
        }
        let Some(usage) = memory::sample(&self.content) else { return };
        let total = memory::mb(usage.total());
        let _ = self.bar.evaluate_script(&format!("window.atom && atom.setMemory({total})"));
        if let Some(popup) = &self.mem_popup {
            let data = serde_json::json!({
                "total": memory::mb(usage.total()),
                "app": memory::mb(usage.app),
                "pages": memory::mb(usage.pages),
                "engine": memory::mb(usage.engine),
            });
            let _ = popup.evaluate_script(&format!("window.atomMemory && atomMemory({data})"));
        }
    }

    /// Окно памяти поверх страницы, под капсулой счётчика.
    fn open_memory(&mut self) {
        let (w, _) = logical_size(&self.window);
        let (pw, ph) = (340.0, 262.0);
        let bounds = Rect {
            position: LogicalPosition::new((w - pw - 12.0).max(0.0), BAR_HEIGHT + 6.0).into(),
            size: ViewSize::new(pw, ph).into(),
        };
        let proxy = self.proxy.clone();
        let popup = windows_options(
            WebViewBuilder::new_with_web_context(&mut self.context),
            pages::STARTED_ARGS.get().map(String::as_str).unwrap_or_default(),
            Theme::Dark,
        )
        .with_bounds(bounds)
        .with_html(pages::memory(&self.token, &self.language()))
        .with_background_color((10, 10, 10, 255))
        .with_ipc_handler(move |req| {
            let _ = proxy.send_event(UserEvent::Message { trusted: true, text: req.into_body() });
        })
        .build_as_child(&self.window);
        if let Ok(popup) = popup {
            let _ = popup.focus();
            self.mem_popup = Some(popup);
            let _ = self.bar.evaluate_script("window.atom && atom.setMemoryOpen(true)");
        }
    }

    fn close_memory(&mut self) {
        if self.mem_popup.take().is_some() {
            let _ = self.bar.evaluate_script("window.atom && atom.setMemoryOpen(false)");
            let _ = self.content.focus();
        }
    }

    fn language(&self) -> String {
        self.settings.read().map(|s| s.ui_language().to_string()).unwrap_or_default()
    }

    /// Проверка обновлений в отдельном потоке: при запуске или по кнопке в настройках.
    fn check_updates(&self, manual: bool) {
        let proxy = self.proxy.clone();
        updater::spawn_check(manual, move |checked, found| {
            let _ = proxy.send_event(UserEvent::UpdateChecked(checked, found, manual));
        });
    }

    fn on_update_checked(&mut self, checked: Option<u64>, found: Option<updater::Found>, manual: bool) {
        if let (Some(time), Ok(mut s)) = (checked, self.settings.write()) {
            s.last_update_check = time;
            let _ = s.save();
        }
        let (kind, version) = match (&checked, &found) {
            (None, _) => ("error", String::new()),
            (Some(_), None) => ("latest", String::new()),
            (Some(_), Some(updater::Found::Ready { version, .. })) => ("ready", version.clone()),
            (Some(_), Some(updater::Found::Available { version, .. })) => ("available", version.clone()),
        };
        if manual {
            let v = serde_json::to_string(&version).unwrap_or_else(|_| "\"\"".into());
            let _ = self
                .content
                .evaluate_script(&format!("window.atomUpdateStatus && atomUpdateStatus('{kind}', {v})"));
        }
        if found.is_some() {
            self.update = found;
            self.show_update_button();
        }
    }

    fn show_update_button(&self) {
        let (version, ready) = match &self.update {
            Some(updater::Found::Ready { version, .. }) => (version, true),
            Some(updater::Found::Available { version, .. }) => (version, false),
            None => return,
        };
        let version = serde_json::to_string(version).unwrap_or_else(|_| "\"\"".into());
        let _ = self.bar.evaluate_script(&format!("window.atom && atom.showUpdate({version}, {ready})"));
    }

    /// Адресная строка показывает то, что на самом деле открыто в движке.
    fn sync_address(&self) {
        let url = self.content.url().unwrap_or_default();
        let arg = serde_json::to_string(pages::display_url(&url)).unwrap_or_else(|_| "\"\"".into());
        let _ = self.bar.evaluate_script(&format!("window.atom && atom.setAddress({arg})"));
    }

    fn on_title(&self, title: &str) {
        let title = title.trim();
        let url = self.content.url().unwrap_or_default();
        if title.is_empty() || title == "Atom" || pages::display_url(&url).is_empty() {
            self.window.set_title("Atom");
        } else {
            self.window.set_title(&format!("{title} — Atom"));
        }
    }

    fn open_here(&self, url: &str) {
        // Только обычные сайты: никаких javascript:, file: и прочих схем из чужих окон.
        if url.starts_with("https://") || url.starts_with("http://") {
            let _ = self.content.load_url(url);
        }
    }

    fn go_home(&self) {
        let _ = self.content.load_url(pages::START_URL);
    }

    fn focus_address(&self) {
        let _ = self.bar.focus();
        let _ = self.bar.evaluate_script("window.atom && atom.focus()");
    }
}

/// Фоновый режим для свёрнутого окна (правило 3):
/// - движок отдаёт лишнюю память (MemoryUsageLevel::Low);
/// - страница замораживается целиком: скрипты и таймеры стоят, процессор 0%.
///   Движок сам не замораживает страницу, которая играет звук, поэтому музыка в фоне
///   продолжает играть. При разворачивании окна всё возвращается как было.
#[cfg(windows)]
fn background_mode(views: &[&WebView], background: bool) {
    use webview2_com::{Microsoft::Web::WebView2::Win32::ICoreWebView2_3, TrySuspendCompletedHandler};
    use windows_core::Interface;
    use wry::{MemoryUsageLevel, WebViewExtWindows};

    for view in views {
        let level = if background { MemoryUsageLevel::Low } else { MemoryUsageLevel::Normal };
        let _ = view.set_memory_usage_level(level);
        if let Ok(core) = view.webview().cast::<ICoreWebView2_3>() {
            unsafe {
                if background {
                    let done = TrySuspendCompletedHandler::create(Box::new(|_, _| Ok(())));
                    let _ = core.TrySuspend(&done);
                } else {
                    let _ = core.Resume();
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn background_mode(_views: &[&WebView], _background: bool) {}

/// Тема для сайтов: тёмная сообщает сайтам «пользователь хочет тёмное», и те, у кого
/// есть своя тёмная тема, включают её сами. Заодно тёмные полосы прокрутки и меню.
fn site_theme(dark_mode: &str) -> Theme {
    if dark_mode == "off" {
        Theme::Light
    } else {
        Theme::Dark
    }
}

#[cfg(windows)]
fn set_site_theme(view: &WebView, dark_mode: &str) {
    use wry::WebViewExtWindows;
    let _ = view.set_theme(site_theme(dark_mode));
}

#[cfg(not(windows))]
fn set_site_theme(_view: &WebView, _dark_mode: &str) {}

/// Настройки, которые есть только в Windows: аргументы движка (эконом-режим, тёмные
/// сайты), тема и тонкие полосы прокрутки поверх страницы. У обеих веб-панелей
/// аргументы одинаковые: у них общая папка данных.
#[cfg(windows)]
fn windows_options<'a>(builder: WebViewBuilder<'a>, args: &str, theme: Theme) -> WebViewBuilder<'a> {
    use wry::{ScrollBarStyle, WebViewBuilderExtWindows};
    builder
        .with_additional_browser_args(args)
        .with_https_scheme(true)
        .with_theme(theme)
        .with_scroll_bar_style(ScrollBarStyle::FluentOverlay)
}

#[cfg(not(windows))]
fn windows_options<'a>(builder: WebViewBuilder<'a>, _args: &str, _theme: Theme) -> WebViewBuilder<'a> {
    builder
}

/// Иконка окна и панели задач: берём ту, что вшита в atom.exe (ресурс №1, см. build.rs).
#[cfg(windows)]
fn window_icon() -> Option<tao::window::Icon> {
    use tao::platform::windows::IconExtWindows;
    tao::window::Icon::from_resource(1, None).ok()
}

#[cfg(not(windows))]
fn window_icon() -> Option<tao::window::Icon> {
    None
}

fn logical_size(window: &Window) -> (f64, f64) {
    let size = window.inner_size().to_logical::<f64>(window.scale_factor());
    (size.width, size.height)
}

fn bar_bounds(width: f64) -> Rect {
    Rect {
        position: LogicalPosition::new(0.0, 0.0).into(),
        size: ViewSize::new(width, BAR_HEIGHT).into(),
    }
}

fn content_bounds(width: f64, height: f64) -> Rect {
    Rect {
        position: LogicalPosition::new(0.0, BAR_HEIGHT).into(),
        size: ViewSize::new(width, (height - BAR_HEIGHT).max(0.0)).into(),
    }
}
