//! Atom — лёгкий браузер на Rust.
//!
//! Окно делится на две части, каждая — своя веб-панель WebView2:
//! - сверху панель адреса (`ui/bar.html`);
//! - ниже страница: сайт, стартовая страница или приветствие при первом запуске.
//!
//! Панели и Rust общаются сообщениями `ТОКЕН|команда|аргумент`. Токен случайный при
//! каждом запуске и есть только в наших страницах, поэтому сайт не может управлять Atom.

// В релизе не показываем окно консоли.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use atom_core::{
    omnibox,
    settings::{SearchEngine, Settings},
};
use std::hash::{BuildHasher, Hasher};
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    window::{Window, WindowBuilder},
};
use wry::{
    dpi::{LogicalPosition, LogicalSize as ViewSize},
    PageLoadEvent, Rect, WebView, WebViewBuilder,
};

const BAR_HEIGHT: f64 = 52.0;
const BAR_HTML: &str = include_str!("../ui/bar.html");
const WELCOME_HTML: &str = include_str!("../ui/welcome.html");
const START_HTML: &str = include_str!("../ui/start.html");

/// События от веб-панелей в главный цикл.
enum UserEvent {
    Message(String),
    PageLoaded(String),
}

fn main() -> wry::Result<()> {
    let token = new_token();
    let mut settings = Settings::load();

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let window = WindowBuilder::new()
        .with_title("Atom")
        .with_window_icon(window_icon())
        .with_inner_size(LogicalSize::new(1280.0, 800.0))
        .with_min_inner_size(LogicalSize::new(480.0, 320.0))
        .build(&event_loop)
        .expect("не удалось создать окно");

    let (width, height) = logical_size(&window);

    let proxy = event_loop.create_proxy();
    let bar = WebViewBuilder::new()
        .with_bounds(bar_bounds(width))
        .with_html(BAR_HTML.replace("__ATOM_TOKEN__", &token))
        .with_background_color((18, 18, 18, 255))
        .with_ipc_handler(move |req| {
            let _ = proxy.send_event(UserEvent::Message(req.into_body()));
        })
        .build_as_child(&window)?;

    let first_page = if settings.is_first_run() {
        WELCOME_HTML.replace("__ATOM_TOKEN__", &token)
    } else {
        start_page(&token, settings.engine())
    };
    let ipc_proxy = event_loop.create_proxy();
    let load_proxy = event_loop.create_proxy();
    let content = WebViewBuilder::new()
        .with_bounds(content_bounds(width, height))
        .with_html(first_page)
        .with_background_color((10, 10, 10, 255)) // без белой вспышки до загрузки
        .with_ipc_handler(move |req| {
            let _ = ipc_proxy.send_event(UserEvent::Message(req.into_body()));
        })
        .with_on_page_load_handler(move |event, url| {
            if let PageLoadEvent::Finished = event {
                let _ = load_proxy.send_event(UserEvent::PageLoaded(url));
            }
        })
        .build_as_child(&window)?;

    event_loop.run(move |event, _, control_flow| {
        // Правило 3: ждём событий, а не крутим цикл. В простое — 0% процессора.
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                *control_flow = ControlFlow::Exit;
            }
            Event::WindowEvent { event: WindowEvent::Resized(_), .. } => {
                let (w, h) = logical_size(&window);
                let _ = bar.set_bounds(bar_bounds(w));
                let _ = content.set_bounds(content_bounds(w, h));
            }
            Event::UserEvent(UserEvent::Message(msg)) => {
                handle_message(&msg, &token, &mut settings, &bar, &content);
            }
            Event::UserEvent(UserEvent::PageLoaded(url)) => {
                // Наши страницы (приветствие, стартовая) адреса не показывают.
                let shown = if url.starts_with("about:") || url.starts_with("data:") { "" } else { url.as_str() };
                let arg = serde_json::to_string(shown).unwrap_or_else(|_| "\"\"".into());
                let _ = bar.evaluate_script(&format!("window.atom && atom.setAddress({arg})"));
            }
            _ => {}
        }
    });
}

/// Выполняет команду от наших страниц. Сообщения без верного токена игнорируются.
fn handle_message(msg: &str, token: &str, settings: &mut Settings, bar: &WebView, content: &WebView) {
    let mut parts = msg.splitn(3, '|');
    if parts.next() != Some(token) {
        return;
    }
    let cmd = parts.next().unwrap_or("");
    let arg = parts.next().unwrap_or("");

    match cmd {
        "go" => {
            if let Some(url) = omnibox::resolve(arg, settings.engine()) {
                let _ = content.load_url(&url);
            }
        }
        "back" => {
            let _ = content.evaluate_script("history.back()");
        }
        "forward" => {
            let _ = content.evaluate_script("history.forward()");
        }
        "reload" => {
            let _ = content.evaluate_script("location.reload()");
        }
        "home" => {
            let _ = content.load_html(&start_page(token, settings.engine()));
            let _ = bar.evaluate_script("window.atom && atom.setAddress('')");
        }
        "engine" => {
            if let Some(engine) = SearchEngine::from_id(arg) {
                settings.search_engine = Some(engine);
                let _ = settings.save();
                let _ = content.load_html(&start_page(token, engine));
            }
        }
        _ => {}
    }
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

fn start_page(token: &str, engine: SearchEngine) -> String {
    let name = match engine {
        SearchEngine::Google => "Google",
        SearchEngine::DuckDuckGo => "DuckDuckGo",
        SearchEngine::Bing => "Bing",
    };
    START_HTML.replace("__ATOM_TOKEN__", token).replace("__ATOM_ENGINE__", name)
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

/// Случайный токен на один запуск: время + случайное зерно хешера из std.
fn new_token() -> String {
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default(),
    );
    let a = hasher.finish();
    hasher.write_u64(a);
    format!("{:016x}{:016x}", a, hasher.finish())
}
