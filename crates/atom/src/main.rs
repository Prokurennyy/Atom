//! Atom — лёгкий браузер на Rust.
//!
//! Сейчас это стартовый каркас: одно окно со стартовой страницей.
//! Вкладки, лестница сна, блокировка рекламы и счётчик памяти появятся
//! в версии 0.1 по плану из README.

// В релизе не показываем окно консоли.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoop},
    window::WindowBuilder,
};
use wry::WebViewBuilder;

const START_PAGE: &str = include_str!("start.html");

fn main() -> wry::Result<()> {
    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title("Atom")
        .with_inner_size(LogicalSize::new(1280.0, 800.0))
        .build(&event_loop)
        .expect("не удалось создать окно");

    let _webview = WebViewBuilder::new()
        .with_html(START_PAGE)
        .with_background_color((10, 10, 10, 255)) // без белой вспышки при запуске
        .build(&window)?;

    event_loop.run(move |event, _, control_flow| {
        // Правило 3: ждём событий, а не крутим цикл. В простое — 0% процессора.
        *control_flow = ControlFlow::Wait;

        if let Event::WindowEvent {
            event: WindowEvent::CloseRequested,
            ..
        } = event
        {
            *control_flow = ControlFlow::Exit;
        }
    });
}
