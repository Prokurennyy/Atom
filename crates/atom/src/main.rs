//! Atom — лёгкий браузер на Rust.
//!
//! Окно: сверху панель (`ui/bar.html`: вкладки и адресная строка), ниже — страница
//! активной вкладки. У каждой вкладки своя веб-панель WebView2; неактивные вкладки
//! проходят лестницу сна (`atom_core::sleep`): скрыта → заморожена → выгружена.
//!
//! Команды от наших страниц приходят как `ТОКЕН|команда|аргумент` и выполняются,
//! только если совпал токен (новый при каждом запуске) и отправитель — наша панель,
//! всплывающее окно или внутренняя страница `https://atom.localhost/…`. Обычный сайт
//! может прислать только безобидные сигналы без данных (`!nav`, `!key|…`).

// В релизе не показываем окно консоли.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;
mod fatal;
mod memory;
mod modules;
mod pages;
mod power;
mod savedlg;
mod testhooks;
mod updater;

use atom_core::{
    bookmarks::Bookmarks,
    filters::{self, Blocker},
    history::History,
    ipc::{self, Key, PendingKey, RateLimit, Signal},
    launch::{self, Launch},
    navigation::{self, Nav},
    omnibox, permissions,
    session::{SavedTab, SavedWindow, Session},
    settings::{SearchEngine, Settings},
    sleep::{self, Stage, Step},
    store,
    suggest::{self, Suggestion},
};
use pages::{Download, Shared};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet, VecDeque},
    path::PathBuf,
    rc::Rc,
    sync::{
        atomic::{AtomicU32, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};
use tao::{
    dpi::{LogicalSize, PhysicalPosition, PhysicalSize},
    event::{Event, StartCause, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy},
    window::{Window, WindowBuilder},
};
use wry::{
    dpi::{LogicalPosition, LogicalSize as ViewSize},
    PageLoadEvent, Rect, Theme, WebContext, WebView, WebViewBuilder,
};

/// Отладка: `ATOM_DISABLE=blocker,script,navdone,eff` выключает части, чтобы найти виновника сбоя.
fn disabled(part: &str) -> bool {
    std::env::var("ATOM_DISABLE").map(|v| v.split(',').any(|p| p.trim() == part)).unwrap_or(false)
}

/// Высота панели: полоса вкладок (44) + адресная строка (52).
const BAR_HEIGHT: f64 = 96.0;

/// Автосохранение паролей движка: настройка человека. Проверочный режим `autosave-off`
/// (только в отдельной папке данных) выключает его, не трогая сохранённую настройку.
fn password_autosave(s: &Settings) -> bool {
    s.save_passwords && !testhooks::get().autosave_off
}
const MEM_POLL: Duration = Duration::from_secs(5);
const MEM_POLL_OPEN: Duration = Duration::from_secs(1);
const MAX_CLOSED: usize = 25;

/// Кто прислал сообщение.
#[derive(Clone, Copy, PartialEq)]
enum Source {
    Bar,
    Popup,
    Tab(u64),
}

/// События от веб-панелей и фоновых потоков в главный цикл.
enum UserEvent {
    Message {
        from: Source,
        trusted: bool,
        text: String,
    },
    PageLoaded(u64),
    Title(u64, String),
    /// Сайт хочет открыть новое окно — открываем вкладку.
    /// Сайт просит новое окно; сам запрос ждёт в `App::popups`.
    Popup,
    /// Сайт начинает загрузку; сам запрос ждёт в `App::download_asks`.
    DownloadAsk,
    /// Сайт просит разрешение; сам запрос ждёт в `App::perm_asks`.
    PermissionAsk,
    /// Сохранённые решения о разрешениях (вид, источник, разрешено) — для настроек.
    PermissionList(Vec<(i32, String, bool)>),
    /// Обновить список разрешений в открытых настройках.
    PermissionRefresh,
    /// Сбросить все эти сохранённые решения.
    PermissionResetAll(Vec<(i32, String, bool)>),
    /// Ход загрузки: id, скачано, всего.
    DownloadProgress(u64, u64, Option<u64>),
    /// Загрузка закончилась: id, успех, итоговый путь.
    DownloadFinished(u64, bool, Option<PathBuf>),
    UpdateChecked(Option<u64>, Option<updater::Found>, bool),
    /// Память страниц по главным кадрам и память остальных процессов движка.
    MemoryDetail(Vec<(u32, u64)>, u64),
    /// На вкладке заблокирован запрос или началась новая страница (обновить щит).
    Blocked(u64),
    /// Открыть во вкладке другой адрес: HTTPS-версию или ссылку без слежки.
    Redirect(u64, String),
    /// Навигация закончилась: успех, отменена.
    NavDone(u64, bool, bool),
    /// Загрузка движка блокировки закончилась (готов или не удалось).
    Filters(modules::FilterEvent),
    /// Горячая клавиша вкладок, пойманная движком на вкладке.
    Key(#[allow(dead_code)] u64, Key),
    /// Windows сообщила, что памяти мало.
    LowMemory,
    /// Шаг проверочного режима (только в CI, см. `testhooks.rs`), раз в 100 мс.
    TestTick(u32),
}

/// Что знают о вкладке обработчики движка (они живут вне главного цикла).
#[derive(Default)]
struct TabNet {
    /// Сколько запросов заблокировано на текущей странице.
    blocked: AtomicU32,
    /// Адрес, на который идёт вкладка: сам документ страницы никогда не блокируем.
    main_url: Mutex<String>,
    /// HTTP-адрес, который мы перевели на HTTPS: если HTTPS не откроется — вернёмся.
    upgraded: Mutex<Option<String>>,
    /// Номер документа: растёт с каждым переходом главного кадра.
    doc_seq: AtomicU32,
    /// Нажатие, которое движок видел и которое страница может подтвердить (Ctrl+H…).
    pending_key: Mutex<PendingKey>,
}

struct Tab {
    id: u64,
    /// `None` — вкладка выгружена (спит), движка нет.
    view: Option<WebView>,
    url: String,
    title: String,
    /// Адрес, для которого пришёл заголовок: заголовок мог прийти раньше адреса.
    title_url: String,
    stage: Stage,
    hidden_at: Instant,
    next_check: Option<Instant>,
    audio: bool,
    history_id: Option<u64>,
    history_url: String,
    frame_id: Option<u32>,
    mem: u64,
    net: Arc<TabNet>,
    /// Скрипт модулей в движке этой вкладки.
    script: engine::ScriptSlot,
    /// Исключения и запрет общих правил для скрытия рекламы на текущей странице.
    cosmetic: Option<(HashSet<String>, bool)>,
    /// Лимит сигналов от страницы.
    limit: RateLimit,
    /// Документ, для которого уже отдан CSS (`!css`) и общие правила (`!cls`): раз на документ.
    css_seq: u32,
    cls_seq: u32,
    /// Документ, на котором есть несохранённый ввод.
    dirty_seq: Option<u32>,
    /// Когда вкладка последний раз играла звук.
    last_audio: Option<Instant>,
    /// Вкладка открыта сайтом как окно и ещё не показала ни одной страницы.
    popup_blank: bool,
}

impl Tab {
    fn asleep(id: u64, url: &str, title: &str) -> Tab {
        Tab {
            id,
            view: None,
            url: url.into(),
            title: title.into(),
            title_url: url.into(),
            stage: Stage::Asleep,
            hidden_at: Instant::now(),
            next_check: None,
            audio: false,
            history_id: None,
            history_url: String::new(),
            frame_id: None,
            mem: 0,
            net: Arc::new(TabNet::default()),
            script: engine::ScriptSlot::default(),
            cosmetic: None,
            limit: RateLimit::default(),
            css_seq: u32::MAX,
            cls_seq: u32::MAX,
            dirty_seq: None,
            last_audio: None,
            popup_blank: false,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum PopupKind {
    Memory,
    Menu,
    /// Подсказки адресной строки.
    Suggest,
    /// Подтверждение перед сохранением программы.
    Confirm,
    /// Панель загрузок (открывается сама на каждую загрузку).
    Downloads,
    /// Запрос разрешения сайта (камера, микрофон, геолокация…).
    Permission,
}

struct App {
    window: Window,
    bar: WebView,
    bar_frame: Option<u32>,
    tabs: Vec<Tab>,
    active: u64,
    next_id: u64,
    closed: Vec<SavedTab>,
    token: String,
    shared: Arc<Shared>,
    hidden: bool,
    update: Option<updater::Found>,
    proxy: EventLoopProxy<UserEvent>,
    /// Нужен, чтобы создавать новые веб-панели с той же папкой данных.
    context: WebContext,
    /// Окно памяти или меню: создаётся по клику и уничтожается при закрытии (правило 2).
    popup: Option<(PopupKind, WebView)>,
    next_mem_poll: Instant,
    next_download_id: u64,
    /// Загрузки, которые начал сайт: ждут решения (подтверждение, «Сохранить как»).
    download_asks: Rc<RefCell<VecDeque<(u64, engine::DownloadAsk)>>>,
    /// Загрузка, по которой сейчас открыто окно подтверждения.
    confirming: Option<(u64, engine::DownloadAsk)>,
    /// Принятые загрузки, которые ещё идут: их можно отменить.
    download_ops: HashMap<u64, engine::DownloadHandle>,
    /// Загрузки, у которых все байты получены, а движок их не завершает: так выглядит
    /// задержка SmartScreen. Время, с которого ждём; `None` — окно движка уже показано.
    download_held: HashMap<u64, Option<Instant>>,
    /// Проверочный режим: когда ответить в окне подтверждения.
    test_confirm_at: Option<Instant>,
    /// Запросы разрешений от сайтов: ждут, пока их вкладка станет активной.
    perm_asks: Rc<RefCell<VecDeque<(u64, engine::PermissionAsk)>>>,
    /// Запрос, по которому сейчас открыто окно разрешения.
    asking_perm: Option<(u64, engine::PermissionAsk)>,
    /// Проверочный режим: когда ответить в окне разрешения.
    test_perm_at: Option<Instant>,
    /// Запросы сайтов на новое окно, ждущие вкладку (по порядку).
    popups: Rc<RefCell<VecDeque<engine::Popup>>>,
    /// Панели окон сайтов, ставших загрузкой: вкладки уже нет, панель живёт до конца загрузки.
    parked: Vec<(String, WebView)>,
    /// `new_tab` создаёт панель для окна сайта: адрес откроет сам движок.
    building_popup: bool,
    last_window: Option<SavedWindow>,
    /// Скрипт включённых модулей для страниц (пустой — модулей нет).
    module_js: String,
    /// Когда обновить щит на панели (счётчик заблокированного), не чаще 3 раз в секунду.
    shield_at: Option<Instant>,
    filters_loading: bool,
    /// Подсказки адресной строки: список, выбранная строка, где показать (x, ширина).
    suggestions: Vec<Suggestion>,
    suggest_sel: i64,
    suggest_at: (f64, f64),
    /// Когда закрыть подсказки после ухода фокуса из адресной строки.
    suggest_close_at: Option<Instant>,
    low_memory_watch: bool,
    /// Запрос памяти по вкладкам уже ушёл в движок — второй не шлём.
    mem_detail_pending: bool,
    /// Когда отметить запуск удачным (20 секунд работы).
    launch_ok_at: Option<Instant>,
}

fn main() {
    fatal::install_panic_hook();
    fatal::install_native_crash_log();
    if let Err(err) = run() {
        fatal::show_startup_error(&err.to_string());
    }
}

/// Миллисекунды с начала эпохи — для лимитов IPC и подтверждения клавиш.
fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Отметка «идёт запрос памяти по вкладкам». Если Atom упал во время запроса, при
/// следующем запуске отметка на месте — эксперимент выключается сам (K2).
fn mem_probe_path() -> PathBuf {
    Settings::dir().join("mem-per-tab.pending")
}

fn launch_path() -> PathBuf {
    Settings::dir().join("launch.json")
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    // После «Перезапустить» даём старому движку закрыться: с другими аргументами
    // новый не запустится, пока жив старый.
    if std::env::args().any(|a| a == "--restarted") {
        std::thread::sleep(Duration::from_millis(1500));
    }
    let dir = Settings::dir();
    // Три неудачных запуска подряд — этот запуск в безопасном режиме (K4).
    let safe_mode = Launch::begin(&launch_path(), updater::VERSION).safe_mode;
    let mut settings = Settings::load();
    if mem_probe_path().exists() {
        let _ = std::fs::remove_file(mem_probe_path());
        if settings.mem_per_tab {
            settings.mem_per_tab = false; // прошлый запуск упал во время запроса — выключаем
            let _ = settings.save();
        }
    }
    let shared = Arc::new(Shared {
        history: Mutex::new(History::open(&dir.join("history.jsonl"), settings.history_days, store::now())),
        bookmarks: Mutex::new(Bookmarks::open(&dir.join("bookmarks.json"))),
        favorites: Mutex::new(atom_core::favorites::Favorites::open(&dir.join("favorites.json"))),
        downloads: Mutex::new(Vec::new()),
        settings: RwLock::new(settings.clone()),
        blocker: RwLock::new(None),
        http_ok: Mutex::new(HashSet::new()),
        filters_failed: std::sync::atomic::AtomicBool::new(false),
        safe_mode,
    });
    let mut session: Session = store::load_json(&dir.join("session.json"));
    if !settings.restore_session() || safe_mode {
        session.tabs.clear(); // в безопасном режиме сеанс не открываем, но и не стираем
    }

    let token = pages::new_token();
    // В безопасном режиме движок запускается с настройками по умолчанию.
    let browser_args = if safe_mode { Settings::default().browser_args() } else { settings.browser_args() };
    let _ = pages::STARTED_ARGS.set(browser_args.clone());

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let mut builder = WindowBuilder::new().with_title("Atom").with_window_icon(window_icon()).with_min_inner_size(LogicalSize::new(560.0, 360.0));
    // Окно там же и того же размера, что в прошлый раз — если тот монитор на месте.
    let saved = session.window.filter(|w| {
        w.width >= 400
            && w.height >= 300
            && event_loop.available_monitors().any(|m| {
                let (p, s) = (m.position(), m.size());
                w.x + 120 > p.x && w.x < p.x + s.width as i32 - 40 && w.y + 40 > p.y && w.y < p.y + s.height as i32 - 40
            })
    });
    builder = match saved {
        Some(w) => builder.with_inner_size(PhysicalSize::new(w.width, w.height)).with_position(PhysicalPosition::new(w.x, w.y)).with_maximized(w.maximized),
        None => builder.with_inner_size(LogicalSize::new(1280.0, 800.0)),
    };
    let window = builder.build(&event_loop)?;
    let (width, _) = logical_size(&window);

    // Данные движка (cookie, кэш, пароли) — в %LOCALAPPDATA%\Atom\WebView2.
    let mut context = WebContext::new(Some(dir.join("WebView2")));
    let bar_proxy = event_loop.create_proxy();
    let bar = windows_options(WebViewBuilder::new_with_web_context(&mut context), &browser_args, Theme::Dark)
        .with_bounds(bar_bounds(width))
        .with_html(pages::bar(&token, settings.ui_language()))
        .with_background_color((10, 10, 10, 255))
        .with_ipc_handler(move |req| {
            let _ = bar_proxy.send_event(UserEvent::Message { from: Source::Bar, trusted: true, text: req.into_body() });
        })
        .build_as_child(&window)?;

    let mut app = App {
        window,
        bar_frame: engine::main_frame_id(&bar),
        bar,
        tabs: Vec::new(),
        active: 0,
        next_id: 1,
        closed: Vec::new(),
        token,
        shared,
        hidden: false,
        update: None,
        proxy: event_loop.create_proxy(),
        context,
        popup: None,
        next_mem_poll: Instant::now() + Duration::from_secs(2),
        next_download_id: 1,
        popups: Rc::default(),
        download_asks: Rc::default(),
        confirming: None,
        download_ops: HashMap::new(),
        download_held: HashMap::new(),
        test_confirm_at: None,
        perm_asks: Rc::default(),
        asking_perm: None,
        test_perm_at: None,
        building_popup: false,
        parked: Vec::new(),
        last_window: saved,
        module_js: String::new(),
        shield_at: None,
        filters_loading: false,
        suggestions: Vec::new(),
        suggest_sel: -1,
        suggest_at: (0.0, 0.0),
        suggest_close_at: None,
        low_memory_watch: false,
        mem_detail_pending: false,
        launch_ok_at: Some(Instant::now() + Duration::from_secs(launch::OK_AFTER_SECS)),
    };
    if settings.sleep_on_low_memory {
        app.start_low_memory_watch();
    }
    app.module_js = app.build_module_js();
    // Блокировка рекламы: движок грузится в фоне, только если модуль включён (правило 2).
    if settings.adblock && !safe_mode {
        app.ensure_filters();
    }
    engine::configure_profile(&app.bar, password_autosave(&settings), settings.autofill);
    if testhooks::get().autosave_off {
        testhooks::log("autosave-off applied");
    }

    // Вкладки: первый запуск — приветствие; иначе прошлый сеанс (все спят, грузится
    // только активная — ленивый запуск); иначе новая вкладка.
    // Адреса из командной строки (Atom как браузер по умолчанию, замеры atom-bench).
    let cli_urls: Vec<String> = std::env::args().skip(1).filter(|a| !a.starts_with("--")).filter_map(|a| omnibox::resolve(&a, settings.engine())).collect();
    if !cli_urls.is_empty() {
        for (i, url) in cli_urls.iter().enumerate() {
            app.new_tab(url, i == 0, false);
        }
    } else if settings.is_first_run() {
        app.new_tab(pages::WELCOME_URL, true, false);
    } else if !session.tabs.is_empty() {
        for saved in &session.tabs {
            let id = app.next_id;
            app.next_id += 1;
            let url = if saved.url.is_empty() { pages::START_URL } else { saved.url.as_str() };
            app.tabs.push(Tab::asleep(id, url, &saved.title));
        }
        let id = app.tabs[session.active_index()].id;
        app.activate(id);
    } else {
        app.new_tab(pages::START_URL, true, false);
    }

    // Автообновление: один раз при запуске и не чаще раза в сутки (правило 3).
    // В безопасном режиме — сразу и без условий: исправленная версия может уже выйти.
    if safe_mode {
        app.check_updates(true);
    } else if settings.auto_update && atom_core::update::is_due(settings.last_update_check, updater::now()) && updater::VERSION != "0.0.0-dev" {
        app.check_updates(false);
    }

    if testhooks::get().active {
        let proxy = app.proxy.clone();
        std::thread::spawn(move || {
            for n in 0..3000u32 {
                std::thread::sleep(Duration::from_millis(100));
                if proxy.send_event(UserEvent::TestTick(n)).is_err() {
                    return;
                }
            }
        });
    }

    event_loop.run(move |event, _, control_flow| {
        match event {
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                Launch::mark_ok(&launch_path()); // обычное закрытие — не сбой
                app.remember_window();
                app.save_session();
                *control_flow = ControlFlow::Exit;
                return;
            }
            Event::WindowEvent { event: WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. }, .. } => app.on_resize(),
            Event::WindowEvent { event: WindowEvent::Moved(_), .. } => app.remember_window(),
            Event::UserEvent(event) => app.on_user_event(event),
            Event::NewEvents(StartCause::ResumeTimeReached { .. }) => app.on_timer(),
            _ => {}
        }
        // Правило 3: ждём событий, а не крутим цикл. Просыпаемся только к замеру
        // памяти (если окно открыто) или к следующей ступени сна какой-нибудь вкладки.
        *control_flow = app.control_flow();
    });
}

impl App {
    // ───────────────────────── события ─────────────────────────

    fn on_user_event(&mut self, event: UserEvent) {
        match event {
            UserEvent::Message { from, trusted, text } => self.on_message(from, trusted, &text),
            UserEvent::PageLoaded(id) => self.on_page_changed(id),
            UserEvent::Title(id, title) => {
                testhooks::log(&format!("title tab={id} {title}"));
                self.on_title(id, title)
            }
            UserEvent::Popup => self.on_popup(),
            UserEvent::DownloadAsk => self.next_download_ask(),
            UserEvent::PermissionAsk => self.next_perm_ask(),
            UserEvent::PermissionList(list) => self.push_permissions(list),
            UserEvent::PermissionRefresh => self.refresh_permissions(),
            UserEvent::PermissionResetAll(list) => {
                let left = Rc::new(std::cell::Cell::new(list.len()));
                if list.is_empty() {
                    self.refresh_permissions();
                }
                for (kind, origin, _) in list {
                    let (p, left) = (self.proxy.clone(), left.clone());
                    engine::reset_permission(&self.bar, kind, &origin, move || {
                        left.set(left.get() - 1);
                        if left.get() == 0 {
                            let _ = p.send_event(UserEvent::PermissionRefresh);
                        }
                    });
                }
            }
            UserEvent::DownloadProgress(id, got, total) => self.on_download_progress(id, got, total),
            UserEvent::Key(_, key) => self.on_key(&key.name()),
            UserEvent::DownloadFinished(id, ok, path) => self.on_download_finished(id, ok, path),
            UserEvent::UpdateChecked(checked, found, manual) => self.on_update_checked(checked, found, manual),
            UserEvent::MemoryDetail(frames, other) => self.on_memory_detail(frames, other),
            UserEvent::Blocked(id) => {
                if id == self.active && self.shield_at.is_none() {
                    self.shield_at = Some(Instant::now() + Duration::from_millis(300));
                }
            }
            UserEvent::Redirect(id, url) => {
                if let Some(v) = self.tabs.iter().find(|t| t.id == id).and_then(|t| t.view.as_ref()) {
                    let _ = v.load_url(&url);
                }
            }
            UserEvent::NavDone(id, ok, cancelled) => self.on_nav_done(id, ok, cancelled),
            UserEvent::TestTick(n) => self.on_test_tick(n),
            UserEvent::LowMemory => {
                if self.shared.settings().sleep_on_low_memory {
                    self.unload_background();
                }
            }
            UserEvent::Filters(modules::FilterEvent::Failed) => {
                self.filters_loading = false;
                self.shared.filters_failed.store(true, Ordering::Relaxed);
            }
            UserEvent::Filters(modules::FilterEvent::Ready(blocker, updated)) => {
                self.filters_loading = false;
                self.shared.filters_failed.store(false, Ordering::Relaxed);
                if let Some(time) = updated {
                    self.update_settings(|s| s.filters_updated = time);
                }
                // Модуль успели выключить, пока грузились списки, — движок не держим.
                if self.shared.settings().adblock {
                    if let Ok(mut b) = self.shared.blocker.write() {
                        *b = Some(blocker);
                    }
                }
            }
        }
    }

    /// Проверочные режимы CI (`testhooks.rs`). В обычном Atom не вызывается.
    fn on_test_tick(&mut self, n: u32) {
        let hooks = testhooks::get();
        if hooks.typing {
            match n {
                60 => {
                    self.focus_address();
                    testhooks::log("typing-ready");
                }
                // Во время набора — новая фоновая вкладка (как Ctrl+клик или восстановление).
                78 => {
                    self.new_tab(&hooks.url, false, false);
                    testhooks::log("typing-bg-tab");
                }
                160 => {
                    let _ = self.bar.evaluate_script("window.ipc.postMessage(TOKEN + '|testval|' + document.getElementById('addr').value)");
                }
                _ => {}
            }
        }
        if self.test_perm_at.is_some_and(|t| Instant::now() >= t) {
            self.test_perm_at = None;
            self.on_perm_answer(hooks.perm == Some(true), true);
        }
        if self.test_confirm_at.is_some_and(|t| Instant::now() >= t) {
            self.test_confirm_at = None;
            self.on_confirm(hooks.confirm == Some(true));
        }
        if hooks.crash_at_start && n == 10 {
            std::process::abort();
        }
        if hooks.extinfo_storm && n < 300 {
            engine::processes_opts(&self.bar, hooks.storm_walk, |_| {});
            for t in &self.tabs {
                if let Some(v) = &t.view {
                    engine::processes_opts(v, hooks.storm_walk, |_| {});
                }
            }
        }
        if hooks.memory_stress && n < 1300 {
            if n % 20 == 0 && n / 20 < 100 {
                self.toggle_popup(PopupKind::Memory); // 50 открытий и 50 закрытий
            }
            if n % 100 == 50 && self.tabs.len() < 13 {
                let url = hooks.url.clone();
                self.new_tab(&url, false, false);
            }
        }
    }

    fn on_timer(&mut self) {
        let now = Instant::now();
        if self.launch_ok_at.is_some_and(|t| now >= t) {
            self.launch_ok_at = None;
            Launch::mark_ok(&launch_path());
        }
        if now >= self.next_mem_poll {
            self.poll_memory();
        }
        if self.suggest_close_at.is_some_and(|t| now >= t) {
            self.suggest_close_at = None;
            self.close_suggest();
        }
        if self.shield_at.is_some_and(|t| now >= t) {
            self.shield_at = None;
            self.push_shield();
        }
        self.tick_tabs();
    }

    fn control_flow(&self) -> ControlFlow {
        let mut next: Option<Instant> =
            self.tabs.iter().filter_map(|t| t.next_check).chain(self.shield_at).chain(self.suggest_close_at).chain(self.launch_ok_at).min();
        if self.mem_counter_on() && !self.hidden {
            next = Some(next.map_or(self.next_mem_poll, |n| n.min(self.next_mem_poll)));
        }
        // Пока идут загрузки — проверка раз в секунду (задержка SmartScreen); без загрузок — ничего.
        if self.download_held.values().any(|t| t.is_some()) || !self.download_ops.is_empty() {
            let soon = Instant::now() + Duration::from_secs(1);
            next = Some(next.map_or(soon, |n| n.min(soon)));
        }
        match next {
            Some(when) => ControlFlow::WaitUntil(when),
            None => ControlFlow::Wait,
        }
    }

    fn on_message(&mut self, from: Source, trusted: bool, text: &str) {
        // Сигналы — от любой страницы (K3): разбор с лимитами, никаких команд браузера.
        if text.starts_with('!') {
            if let Source::Tab(id) = from {
                self.on_signal(id, text);
            }
            return;
        }
        if text.len() > ipc::MAX_TRUSTED {
            return;
        }

        // Команды — только от наших страниц и только с верным токеном.
        let mut parts = text.splitn(3, '|');
        if !trusted || parts.next() != Some(self.token.as_str()) {
            return;
        }
        let cmd = parts.next().unwrap_or("");
        let arg = parts.next().unwrap_or("");
        let id_arg = arg.parse::<u64>().unwrap_or(0);
        match cmd {
            "ready" => {
                self.push_tabs();
                self.sync_address();
                self.show_update_button();
                self.push_downloads();
                self.push_shield();
                if self.shared.safe_mode {
                    let _ = self.bar.evaluate_script("window.atom && atom.setSafeMode && atom.setSafeMode(true)");
                }
                self.next_mem_poll = Instant::now();
            }
            "suggest" => self.on_suggest(arg),
            "suggest_sel" => {
                self.suggest_sel = arg.parse().unwrap_or(-1);
                self.push_suggest_popup();
            }
            "suggest_blur" => self.suggest_close_at = Some(Instant::now() + Duration::from_millis(250)),
            "suggest_ready" => self.push_suggest_popup(),
            "go_url" => {
                self.close_suggest();
                let _ = self.bar.evaluate_script("window.atom && atom.blurAddress()");
                if arg.starts_with("https://") || arg.starts_with("http://") {
                    self.navigate_active(arg);
                }
            }
            "go" => {
                self.close_suggest();
                let engine = self.shared.settings().engine();
                if let Some(url) = omnibox::resolve(arg, engine) {
                    self.navigate_active(&url);
                }
            }
            "back" => self.with_active_view(|v| {
                let _ = v.go_back();
            }),
            "forward" => self.with_active_view(|v| {
                let _ = v.go_forward();
            }),
            "reload" => self.with_active_view(|v| {
                let _ = v.reload();
            }),
            "tab_new" => {
                self.close_popup();
                self.new_tab(pages::START_URL, true, false);
                self.focus_address();
            }
            "tab_select" => self.activate(id_arg),
            "tab_close" => self.close_tab(id_arg),
            "tab_sleep" => self.sleep_tab(id_arg),
            "key" => self.on_key(arg),
            "key_reopen" => {
                self.close_popup();
                self.on_key("reopen");
            }
            "star" => self.toggle_bookmark(),
            "shield" => self.toggle_site_blocking(),
            "awake_toggle" => {
                self.close_popup();
                if let Some(url) = self.active_view().and_then(|v| v.url().ok()).filter(|u| u.starts_with("http")) {
                    let host = filters::host(&url);
                    let on = self.shared.settings().keeps_awake(&url);
                    self.update_settings(|s| {
                        if on {
                            s.keep_awake.retain(|h| !(host == *h || host.ends_with(&format!(".{h}"))));
                        } else {
                            s.keep_awake.push(host.clone());
                        }
                    });
                    let now = Instant::now();
                    for t in &mut self.tabs {
                        if t.id != self.active && t.view.is_some() {
                            t.next_check = Some(now);
                        }
                    }
                }
            }
            "awake_remove" => self.update_settings(|s| s.keep_awake.retain(|h| h != arg)),
            "adblock_allow_clear" => {
                self.update_settings(|s| s.adblock_allow.clear());
                self.push_shield();
            }
            "open_scripts" => {
                let dir = modules::ensure_scripts_dir();
                let _ = std::process::Command::new("explorer.exe").arg(dir).spawn();
            }
            "reload_scripts" => self.apply_modules(),
            "mem" => self.toggle_popup(PopupKind::Memory),
            "menu" => self.toggle_popup(PopupKind::Menu),
            "popup_close" => self.close_popup(),
            "mem_ready" => self.poll_memory(),
            // Избранное стартовой страницы: только со страниц Atom во вкладках.
            "fav_add" | "fav_edit" | "fav_remove" | "fav_move" if matches!(from, Source::Tab(_)) => {
                let v: serde_json::Value = serde_json::from_str(arg).unwrap_or_default();
                let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).map(|x| x as usize);
                let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
                if let Ok(mut f) = self.shared.favorites.lock() {
                    match cmd {
                        "fav_add" => {
                            f.add(&s("title"), &s("url"));
                        }
                        "fav_edit" => {
                            if let Some(i) = n("index") {
                                f.edit(i, &s("title"), &s("url"));
                            }
                        }
                        "fav_remove" => {
                            if let Some(i) = n("index") {
                                f.remove(i);
                            }
                        }
                        _ => {
                            if let (Some(a), Some(b)) = (n("from"), n("to")) {
                                f.move_to(a, b);
                            }
                        }
                    }
                }
                // Другие открытые стартовые страницы — обновить; своя страница уже показала изменение.
                let sender = if let Source::Tab(id) = from { id } else { 0 };
                for t in &self.tabs {
                    if t.id != sender && (t.url == pages::START_URL || t.url.starts_with(&format!("{}?", pages::START_URL))) {
                        if let Some(v) = &t.view {
                            let _ = v.reload();
                        }
                    }
                }
            }
            "open_history" => self.open_internal(pages::HISTORY_URL),
            "open_bookmarks" => self.open_internal(pages::BOOKMARKS_URL),
            "open_downloads" => {
                self.close_popup();
                self.open_internal(pages::DOWNLOADS_URL);
            }
            "downloads" => self.toggle_popup(PopupKind::Downloads),
            "settings" => self.open_internal(pages::SETTINGS_URL),
            "set" => self.set_option(arg),
            "engine" => {
                if let Some(engine) = SearchEngine::from_id(arg) {
                    self.update_settings(|s| s.search_engine = Some(engine));
                    self.navigate_active(pages::START_URL);
                }
            }
            "history_clear" => {
                if let Ok(mut h) = self.shared.history.lock() {
                    h.clear();
                }
                engine::clear(&self.bar, engine::Clear::History);
                for t in &mut self.tabs {
                    t.history_id = None;
                }
            }
            "history_delete" => {
                if let Ok(mut h) = self.shared.history.lock() {
                    h.delete(id_arg);
                }
            }
            "bookmark_remove" => {
                if let Ok(mut b) = self.shared.bookmarks.lock() {
                    b.remove(arg);
                }
                self.sync_address();
            }
            "clear_passwords" => engine::clear(&self.bar, engine::Clear::Passwords),
            "download_open" | "download_show" => self.open_download(id_arg, cmd == "download_show"),
            "download_review" => self.review_download(),
            "testval" if from == Source::Bar && testhooks::get().active => testhooks::log(&format!("testval={arg}")),
            // Ответ принимается только из окна разрешения, не со страниц Atom и не с сайтов.
            "perm_answer" if from == Source::Popup && matches!(self.popup, Some((PopupKind::Permission, _))) => {
                let v: serde_json::Value = serde_json::from_str(arg).unwrap_or_default();
                let allow = v.get("allow").and_then(|x| x.as_bool()).unwrap_or(false);
                let remember = v.get("remember").and_then(|x| x.as_bool()).unwrap_or(false);
                self.on_perm_answer(allow, remember);
            }
            "perm_list" if matches!(from, Source::Tab(_)) => self.refresh_permissions(),
            "perm_reset" if matches!(from, Source::Tab(_)) => {
                let v: serde_json::Value = serde_json::from_str(arg).unwrap_or_default();
                if let (Some(kind), Some(origin)) = (v.get("kind").and_then(|x| x.as_i64()), v.get("origin").and_then(|x| x.as_str())) {
                    let p = self.proxy.clone();
                    engine::reset_permission(&self.bar, kind as i32, origin, move || {
                        let _ = p.send_event(UserEvent::PermissionRefresh);
                    });
                }
            }
            "perm_reset_all" if matches!(from, Source::Tab(_)) => {
                let p = self.proxy.clone();
                engine::list_permissions(&self.bar, move |list| {
                    let _ = p.send_event(UserEvent::PermissionResetAll(list));
                });
            }
            "dl_cancel" => {
                if let Some(op) = self.download_ops.get(&id_arg) {
                    op.cancel();
                }
            }
            // Ответ принимается только из окна подтверждения, не со страниц Atom.
            "dl_confirm" if from == Source::Popup && matches!(self.popup, Some((PopupKind::Confirm, _))) => self.on_confirm(arg == "save"),
            "check_update" => self.check_updates(true),
            "update" => {
                if let Some(updater::Found::Ready { installer, signature, .. }) = &self.update {
                    if updater::install(installer, signature).is_ok() {
                        Launch::mark_ok(&launch_path());
                        self.save_session();
                        // Закрываемся, установщик заменит файлы и запустит Atom снова.
                        std::process::exit(0);
                    }
                } else if let Some(updater::Found::Available { page, .. }) = &self.update {
                    let page = page.clone();
                    self.new_tab(&page, true, true);
                }
            }
            "restart" => {
                Launch::mark_ok(&launch_path());
                self.save_session();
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
            _ => {}
        }
        let _ = from;
    }

    /// Сигнал страницы. Лимит частоты на вкладку; CSS — раз на документ; клавиша —
    /// только если движок сам видел это нажатие меньше секунды назад.
    fn on_signal(&mut self, id: u64, text: &str) {
        let now = now_ms();
        let Some(tab) = self.tabs.iter_mut().find(|t| t.id == id) else { return };
        if !tab.limit.allow(now) {
            return;
        }
        let doc = tab.net.doc_seq.load(Ordering::Relaxed);
        match ipc::parse_signal(text) {
            Some(Signal::Nav) => self.on_page_changed(id),
            Some(Signal::Key(key)) => {
                let confirmed = !key.reserved() && tab.net.pending_key.lock().map(|mut p| p.confirm(key, now)).unwrap_or(false);
                if confirmed {
                    self.on_key(&key.name());
                }
            }
            Some(Signal::Css) => {
                if tab.css_seq != doc {
                    tab.css_seq = doc;
                    self.inject_page_css(id);
                }
            }
            Some(Signal::Cls(names)) => {
                if tab.cls_seq != doc {
                    tab.cls_seq = doc;
                    self.inject_generic_css(id, &names);
                }
            }
            Some(Signal::Dirty(on)) => tab.dirty_seq = on.then_some(doc),
            None => {}
        }
    }

    fn on_key(&mut self, key: &str) {
        match key {
            "focus" => self.focus_address(),
            "home" => self.navigate_active(pages::START_URL),
            "newtab" => {
                self.new_tab(pages::START_URL, true, false);
                self.focus_address();
            }
            "close" => self.close_tab(self.active),
            "next" | "prev" => {
                if let Some(i) = self.index(self.active) {
                    let n = self.tabs.len();
                    let j = if key == "next" { (i + 1) % n } else { (i + n - 1) % n };
                    let id = self.tabs[j].id;
                    self.activate(id);
                }
            }
            "reopen" => {
                if let Some(t) = self.closed.pop() {
                    self.new_tab(&t.url, true, true);
                }
            }
            "history" => self.open_internal(pages::HISTORY_URL),
            "downloads" => self.open_internal(pages::DOWNLOADS_URL),
            "bookmarks" => self.open_internal(pages::BOOKMARKS_URL),
            "bookmark" => self.toggle_bookmark(),
            k if k.starts_with("tab") => {
                if let Ok(n) = k[3..].parse::<usize>() {
                    // Ctrl+9 — последняя вкладка, как в Chrome.
                    let i = if n == 9 { self.tabs.len().saturating_sub(1) } else { n.saturating_sub(1) };
                    if let Some(t) = self.tabs.get(i) {
                        let id = t.id;
                        self.activate(id);
                    }
                }
            }
            _ => {}
        }
    }

    // ───────────────────────── вкладки ─────────────────────────

    fn index(&self, id: u64) -> Option<usize> {
        self.tabs.iter().position(|t| t.id == id)
    }

    fn active_view(&self) -> Option<&WebView> {
        self.tabs.iter().find(|t| t.id == self.active).and_then(|t| t.view.as_ref())
    }

    fn with_active_view(&self, f: impl FnOnce(&WebView)) {
        if let Some(v) = self.active_view() {
            f(v);
        }
    }

    /// Создаёт веб-панель вкладки: обработчики, перехват запросов, скрипт модулей —
    /// и только потом открывает адрес, чтобы первая же страница получила всё это.
    fn build_view(&mut self, id: u64, url: &str, visible: bool, net: &Arc<TabNet>) -> Option<(WebView, engine::ScriptSlot)> {
        let (w, h) = logical_size(&self.window);
        let s = self.shared.settings();
        let args = pages::STARTED_ARGS.get().cloned().unwrap_or_default();
        let (shared, token) = (self.shared.clone(), self.token.clone());
        let p = self.proxy.clone();
        let (p_load, p_title, p_nav) = (p.clone(), p.clone(), p.clone());
        let (nav_shared, nav_net) = (self.shared.clone(), net.clone());
        let view = windows_options(WebViewBuilder::new_with_web_context(&mut self.context), &args, site_theme(s.dark_mode()))
            .with_bounds(content_bounds(w, h))
            .with_visible(visible)
            .with_background_color((10, 10, 10, 255)) // без белой вспышки до загрузки
            .with_custom_protocol("atom".into(), move |_id, req| pages::serve(&req, &token, &shared))
            .with_initialization_script_for_main_only(pages::PAGE_SCRIPT, true)
            .with_navigation_handler(move |url| navigation_allowed(id, &url, &nav_shared, &nav_net, &p_nav))
            .with_ipc_handler(move |req| {
                // Адрес отправителя сообщает сам движок, сайт его подделать не может.
                let trusted = req.uri().to_string().starts_with(pages::ORIGIN);
                let _ = p.send_event(UserEvent::Message { from: Source::Tab(id), trusted, text: req.into_body() });
            })
            .with_on_page_load_handler(move |event, _| {
                if let PageLoadEvent::Finished = event {
                    let _ = p_load.send_event(UserEvent::PageLoaded(id));
                }
            })
            .with_document_title_changed_handler(move |title| {
                let _ = p_title.send_event(UserEvent::Title(id, title));
            })
            // Фокус не забирать: фоновая вкладка, созданная во время набора, увела бы нажатия
            // в скрытое окно (звук ошибки Windows). Фокус ставит `activate`.
            .with_focused(false)
            .build_as_child(&self.window)
            .ok()?;

        // Блокировка рекламы: решатель подключён всегда, перехват — только при включённом модуле.
        let (b_shared, b_net, p_block) = (self.shared.clone(), net.clone(), self.proxy.clone());
        if !disabled("blocker") {
            engine::install_blocker(&view, move |uri, kind, source| should_block(id, uri, kind, source, &b_shared, &b_net, &p_block));
            engine::set_blocking(&view, s.adblock && !self.shared.safe_mode);
        }
        // Горячие клавиши вкладок — движком (K3): работают и во вложенных рамках,
        // сайт не может их подделать. Остальные (Ctrl+H…) сначала получает страница.
        let (p_key, key_net) = (self.proxy.clone(), net.clone());
        engine::on_accelerator(&view, move |vk, ctrl, shift, alt, repeat| {
            let Some(key) = ipc::accelerator(vk, ctrl, shift, alt) else { return false };
            if key.reserved() {
                if !repeat {
                    let _ = p_key.send_event(UserEvent::Key(id, key));
                }
                return true;
            }
            if let Ok(mut p) = key_net.pending_key.lock() {
                p.set(key, now_ms());
            }
            false
        });
        let p_nav_done = self.proxy.clone();
        if !disabled("navdone") {
            engine::on_navigation_completed(&view, move |ok, cancelled| {
                let _ = p_nav_done.send_event(UserEvent::NavDone(id, ok, cancelled));
            });
        }
        let slot = engine::ScriptSlot::default();
        if !disabled("script") {
            engine::set_document_script(&view, &self.module_js, &slot);
        }
        // Ссылки «в новой вкладке» открываются в этой панели как окно сайта (Referer,
        // связь с открывшей страницей, формы — как в Chrome).
        // Разрешения: движок ждёт решения человека в окне Atom.
        let (perms, p_perm) = (self.perm_asks.clone(), self.proxy.clone());
        engine::on_permission(&view, move |ask| {
            perms.borrow_mut().push_back((id, ask));
            let _ = p_perm.send_event(UserEvent::PermissionAsk);
        });
        // Загрузки: движок ждёт решения Atom (подтверждение программы, «Сохранить как»).
        let (asks, p_ask) = (self.download_asks.clone(), self.proxy.clone());
        engine::on_download_starting(&view, move |ask| {
            asks.borrow_mut().push_back((id, ask));
            let _ = p_ask.send_event(UserEvent::DownloadAsk);
        });
        let (popups, p_popup) = (self.popups.clone(), self.proxy.clone());
        engine::on_new_window(&view, move |popup| {
            popups.borrow_mut().push_back(popup);
            let _ = p_popup.send_event(UserEvent::Popup);
        });
        if !self.building_popup {
            let _ = view.load_url(url);
        }
        Some((view, slot))
    }

    /// Сайт просит новое окно: обычный сайт — новая вкладка рядом, адрес открывает движок;
    /// javascript:, file: и прочее — отказ.
    fn on_popup(&mut self) {
        let Some(popup) = self.popups.borrow_mut().pop_front() else { return };
        let url = popup.url.clone();
        testhooks::log(&format!("popup url={url}"));
        if !(url.starts_with("https://") || url.starts_with("http://") || url == "about:blank") {
            engine::finish_popup(popup, None);
            return;
        }
        self.building_popup = true;
        let id = self.new_tab(&url, true, true);
        self.building_popup = false;
        let tab = self.tabs.iter_mut().find(|t| t.id == id);
        if let Some(t) = tab {
            t.popup_blank = true;
            engine::finish_popup(popup, t.view.as_ref());
        } else {
            engine::finish_popup(popup, None);
        }
    }

    /// Новая вкладка. `after_active` — открыть рядом с текущей (ссылки), иначе в конце.
    fn new_tab(&mut self, url: &str, activate: bool, after_active: bool) -> u64 {
        self.close_popup();
        let id = self.next_id;
        self.next_id += 1;
        let mut tab = Tab::asleep(id, url, "");
        let built = self.build_view(id, url, false, &tab.net.clone());
        if let Some((view, slot)) = built {
            tab.frame_id = engine::main_frame_id(&view);
            tab.stage = Stage::Hidden;
            tab.next_check = Some(Instant::now()); // расписание сна посчитает tick_tabs
            tab.view = Some(view);
            tab.script = slot;
        }
        let pos = match (after_active, self.index(self.active)) {
            (true, Some(i)) => i + 1,
            _ => self.tabs.len(),
        };
        self.tabs.insert(pos, tab);
        if activate {
            self.activate(id);
        } else {
            self.push_tabs();
            self.save_session();
        }
        id
    }

    fn activate(&mut self, id: u64) {
        let Some(idx) = self.index(id) else { return };
        if !self.perm_asks.borrow().is_empty() {
            let _ = self.proxy.send_event(UserEvent::PermissionAsk); // запросы этой вкладки
        }
        let now = Instant::now();
        if self.active != id {
            // Прошлая вкладка уходит на лестницу сна.
            if let Some(prev) = self.tabs.iter_mut().find(|t| t.id == self.active) {
                if let Some(v) = &prev.view {
                    let _ = v.set_visible(false);
                    prev.stage = Stage::Hidden;
                    prev.hidden_at = now;
                    prev.next_check = Some(now);
                }
            }
            self.active = id;
        }
        if self.tabs[idx].view.is_none() {
            // Спящая вкладка просыпается: движок создаётся заново по сохранённому адресу.
            let url = self.tabs[idx].url.clone();
            let url = if url.is_empty() { pages::START_URL.to_string() } else { url };
            let net = self.tabs[idx].net.clone();
            let built = self.build_view(id, &url, true, &net);
            let tab = &mut self.tabs[idx];
            if let Some((view, slot)) = built {
                tab.frame_id = engine::main_frame_id(&view);
                tab.view = Some(view);
                tab.script = slot;
            }
        } else if let Some(v) = &self.tabs[idx].view {
            if self.tabs[idx].stage == Stage::Frozen {
                engine::freeze(v, false);
            }
            let (w, h) = logical_size(&self.window);
            let _ = v.set_bounds(content_bounds(w, h));
            let _ = v.set_visible(true);
        }
        let tab = &mut self.tabs[idx];
        tab.stage = if tab.view.is_some() { Stage::Active } else { Stage::Asleep };
        tab.next_check = None;
        if let Some(v) = &tab.view {
            let _ = v.focus();
        }
        self.sync_address();
        self.push_shield();
        self.update_window_title();
        self.push_tabs();
        self.save_session();
        self.check_memory_pressure();
    }

    fn close_tab(&mut self, id: u64) {
        let Some(idx) = self.index(id) else { return };
        self.close_popup();
        let tab = self.tabs.remove(idx);
        if !tab.url.is_empty() && !pages::is_internal(&tab.url) {
            self.closed.push(SavedTab { url: tab.url.clone(), title: tab.title.clone() });
            if self.closed.len() > MAX_CLOSED {
                self.closed.remove(0);
            }
        }
        drop(tab); // веб-панель уничтожается вместе с вкладкой
        if self.tabs.is_empty() {
            self.active = 0;
            self.new_tab(pages::START_URL, true, false);
            return;
        }
        if id == self.active {
            self.active = 0;
            let next = self.tabs[idx.min(self.tabs.len() - 1)].id;
            self.activate(next);
        } else {
            self.push_tabs();
            self.save_session();
        }
    }

    /// «Усыпить» из окна памяти: выгрузить фоновую вкладку сразу.
    fn sleep_tab(&mut self, id: u64) {
        if id == self.active {
            return;
        }
        if let Some(t) = self.tabs.iter_mut().find(|t| t.id == id) {
            t.view = None;
            t.stage = Stage::Asleep;
            t.next_check = None;
            t.mem = 0;
            t.audio = false;
        }
        self.push_tabs();
        self.next_mem_poll = Instant::now() + Duration::from_millis(400);
    }

    /// Лестница сна: заморозить или выгрузить фоновые вкладки, когда пришло время.
    /// Почему фоновую вкладку нельзя усыплять сейчас.
    fn held(t: &Tab, s: &Settings, downloading: &[u64], now: Instant) -> bool {
        let audio_recent = t.audio || sleep::audio_recent(t.last_audio.map(|a| now - a));
        let dirty = t.dirty_seq.is_some_and(|d| d == t.net.doc_seq.load(Ordering::Relaxed));
        (s.keep_audio_awake && audio_recent) || s.keeps_awake(&t.url) || dirty || downloading.contains(&t.id)
    }

    /// Вкладки, у которых сейчас идёт загрузка.
    fn downloading_tabs(&self) -> Vec<u64> {
        self.shared.downloads.lock().map(|d| d.iter().filter(|i| matches!(i.state, "progress" | "check")).map(|i| i.tab).collect()).unwrap_or_default()
    }

    /// Все байты пришли, но движок 6 с не завершает загрузку (обычная проверка антивирусом
    /// заканчивается раньше, окно зря не всплывает): SmartScreen держит файл
    /// и ждёт решения человека. Показываем окно загрузок движка с его предупреждением.
    fn check_held_downloads(&mut self) {
        let now = Instant::now();
        // Опрос раз в секунду, только пока есть загрузки: события движка могут не прийти.
        for (id, op) in &self.download_ops {
            let (got, total, running) = op.progress();
            if running && total > 0 && got >= total {
                self.download_held.entry(*id).or_insert(Some(now));
            }
        }
        let due: Vec<u64> =
            self.download_held.iter().filter(|(_, t)| t.is_some_and(|t| now.duration_since(t) >= Duration::from_secs(6))).map(|(id, _)| *id).collect();
        for id in due {
            self.download_held.insert(id, None);
            if let Ok(mut d) = self.shared.downloads.lock() {
                if let Some(item) = d.iter_mut().find(|i| i.id == id && i.state == "progress") {
                    item.state = "check";
                    testhooks::log(&format!("download-held url={}", item.url));
                }
            }
            self.review_download();
            self.push_downloads();
            self.push_download_panel();
        }
    }

    /// Открыть окно загрузок движка на активной вкладке.
    fn review_download(&mut self) {
        if self.popup.is_some() {
            self.close_popup();
        }
        if let Some(v) = self.tabs.iter().find(|t| t.id == self.active).and_then(|t| t.view.as_ref()) {
            engine::open_download_dialog(v);
        }
    }

    fn tick_tabs(&mut self) {
        self.check_held_downloads();
        let now = Instant::now();
        let s = self.shared.settings();
        let freeze_after = sleep::freeze_after(s.freeze_seconds);
        let downloading = self.downloading_tabs();
        let mut changed = false;
        let mut any_due = false;
        for t in &mut self.tabs {
            if t.id == self.active {
                continue;
            }
            let Some(when) = t.next_check else { continue };
            if when > now {
                continue;
            }
            any_due = true;
            let audio = t.view.as_ref().is_some_and(engine::playing_audio);
            changed |= audio != t.audio;
            t.audio = audio;
            if audio {
                t.last_audio = Some(now);
            }
            // Вкладку держат: звук в последние 3 минуты (паузы между треками), «Никогда не
            // усыплять», несохранённый ввод, идущая загрузка (C3, C4).
            let hold = Self::held(t, &s, &downloading, now);
            if hold && t.stage == Stage::Frozen {
                // Появилась причина держать вкладку после заморозки — будим.
                if let Some(v) = &t.view {
                    engine::freeze(v, false);
                }
                t.stage = Stage::Hidden;
            }
            let mut step = sleep::next_step(t.stage, now - t.hidden_at, hold, freeze_after, s.sleep_minutes);
            if step == Step::Freeze {
                if let Some(v) = &t.view {
                    engine::freeze(v, true);
                }
                t.stage = Stage::Frozen;
                step = sleep::next_step(t.stage, now - t.hidden_at, hold, freeze_after, s.sleep_minutes);
            }
            match step {
                Step::Unload => {
                    t.view = None;
                    t.stage = Stage::Asleep;
                    t.next_check = None;
                    t.mem = 0;
                    changed = true;
                }
                Step::Wait(d) => t.next_check = d.map(|d| now + d),
                Step::Freeze => t.next_check = Some(now + sleep::HOLD_RECHECK),
            }
        }
        if changed {
            self.push_tabs();
        }
        if any_due {
            self.check_memory_pressure();
        }
    }

    fn navigate_active(&mut self, url: &str) {
        if self.active_view().is_some() {
            self.with_active_view(|v| {
                let _ = v.load_url(url);
                let _ = v.focus();
            });
        } else {
            self.new_tab(url, true, false);
        }
    }

    /// Открыть внутреннюю страницу: если уже открыта во вкладке — перейти туда и обновить.
    fn open_internal(&mut self, url: &str) {
        self.close_popup();
        if let Some(id) = self.tabs.iter().find(|t| t.url.starts_with(url)).map(|t| t.id) {
            self.activate(id);
            self.with_active_view(|v| {
                let _ = v.reload();
            });
        } else {
            self.new_tab(url, true, true);
        }
    }

    /// Адрес сменился: перезагрузка страницы или переход внутри одностраничного сайта.
    fn on_page_changed(&mut self, id: u64) {
        let Some(idx) = self.index(id) else { return };
        let Some(url) = self.tabs[idx].view.as_ref().and_then(|v| v.url().ok()) else { return };
        let tab = &mut self.tabs[idx];
        if !url.is_empty() && url != "about:blank" {
            tab.popup_blank = false;
        }
        tab.url = url.clone();
        if !pages::is_internal(&url) && tab.history_url != url {
            let title = if tab.title_url == url { tab.title.clone() } else { String::new() };
            if let Ok(mut h) = self.shared.history.lock() {
                tab.history_id = h.add(&url, &title, store::now());
                tab.history_url = url.clone();
            }
        }
        if id == self.active {
            self.sync_address();
            self.push_shield();
            self.update_window_title();
        }
        self.push_tabs();
        self.save_session();
    }

    fn on_title(&mut self, id: u64, title: String) {
        let Some(idx) = self.index(id) else { return };
        let url = self.tabs[idx].view.as_ref().and_then(|v| v.url().ok()).unwrap_or_default();
        let tab = &mut self.tabs[idx];
        tab.title = title.trim().to_string();
        tab.title_url = url.clone();
        if let (Some(hid), true) = (tab.history_id, tab.history_url == url) {
            if let Ok(mut h) = self.shared.history.lock() {
                h.set_title(hid, &tab.title);
            }
        }
        if id == self.active {
            self.update_window_title();
        }
        self.push_tabs();
    }

    /// Заголовок для полосы вкладок: у стартовой и приветствия — «Новая вкладка».
    fn tab_title(t: &Tab) -> String {
        if t.url.is_empty() || t.url.starts_with(pages::START_URL) || t.url.starts_with(pages::WELCOME_URL) || t.title == "Atom" {
            String::new()
        } else if t.title.is_empty() {
            pages::display_url(&t.url).to_string()
        } else {
            t.title.clone()
        }
    }

    fn tab_letter(t: &Tab) -> String {
        if pages::is_internal(&t.url) {
            return if t.url.starts_with(pages::START_URL) { "+".into() } else { "A".into() };
        }
        let host = t.url.split("://").nth(1).unwrap_or(&t.url).trim_start_matches("www.");
        host.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_else(|| "?".into())
    }

    fn push_tabs(&self) {
        let list: Vec<_> = self
            .tabs
            .iter()
            .map(|t| {
                serde_json::json!({
                    "id": t.id,
                    "title": Self::tab_title(t),
                    "letter": Self::tab_letter(t),
                    "active": t.id == self.active,
                    "asleep": t.stage == Stage::Asleep,
                    "audio": t.audio,
                })
            })
            .collect();
        let _ = self.bar.evaluate_script(&format!("window.atom && atom.setTabs({})", pages::script_json(&serde_json::Value::Array(list))));
    }

    fn update_window_title(&self) {
        let title = self.tabs.iter().find(|t| t.id == self.active).map(Self::tab_title).unwrap_or_default();
        if title.is_empty() {
            self.window.set_title("Atom");
        } else {
            self.window.set_title(&format!("{title} — Atom"));
        }
    }

    /// Адресная строка и звезда показывают то, что на самом деле открыто в движке.
    fn sync_address(&self) {
        let url = self
            .active_view()
            .and_then(|v| v.url().ok())
            .unwrap_or_else(|| self.tabs.iter().find(|t| t.id == self.active).map(|t| t.url.clone()).unwrap_or_default());
        let shown = pages::display_url(&url);
        let star = if shown.is_empty() { "null".to_string() } else { self.shared.bookmarks.lock().map(|b| b.contains(&url)).unwrap_or(false).to_string() };
        let arg = serde_json::to_string(shown).unwrap_or_else(|_| "\"\"".into());
        let _ = self.bar.evaluate_script(&format!("window.atom && (atom.setAddress({arg}), atom.setStar({star}))"));
    }

    fn toggle_bookmark(&mut self) {
        let Some(t) = self.tabs.iter().find(|t| t.id == self.active) else { return };
        let url = t.view.as_ref().and_then(|v| v.url().ok()).unwrap_or_else(|| t.url.clone());
        if pages::is_internal(&url) {
            return;
        }
        let title = Self::tab_title(t);
        if let Ok(mut b) = self.shared.bookmarks.lock() {
            b.toggle(&url, &title, store::now());
        }
        self.sync_address();
    }

    fn focus_address(&self) {
        let _ = self.bar.focus();
        let _ = self.bar.evaluate_script("window.atom && atom.focus()");
    }

    // ───────────────────────── окно ─────────────────────────

    fn on_resize(&mut self) {
        self.close_popup();
        // Свёрнутое окно: прячем всё, движок отдаёт лишнюю память и замораживает
        // страницу. Страница со звуком продолжает играть (правило 3).
        let minimized = self.window.is_minimized();
        if minimized != self.hidden {
            self.hidden = minimized;
            let _ = self.bar.set_visible(!minimized);
            engine::freeze(&self.bar, minimized);
            // Мессенджер (Discord, Telegram…) не замораживаем: в свёрнутом окне он должен
            // получать сообщения. Остальные страницы движок замораживает.
            let awake = self.tabs.iter().find(|t| t.id == self.active).is_some_and(|t| self.shared.settings().keeps_awake(&t.url));
            if let Some(v) = self.active_view() {
                let _ = v.set_visible(!minimized);
                if !awake || !minimized {
                    engine::freeze(v, minimized);
                }
            }
            if !minimized {
                self.next_mem_poll = Instant::now();
            }
            self.apply_efficiency();
        }
        if !minimized {
            let (w, h) = logical_size(&self.window);
            let _ = self.bar.set_bounds(bar_bounds(w));
            if let Some(v) = self.active_view() {
                let _ = v.set_bounds(content_bounds(w, h));
            }
            self.remember_window();
        }
    }

    fn remember_window(&mut self) {
        if self.window.is_minimized() {
            return;
        }
        let maximized = self.window.is_maximized();
        if maximized {
            if let Some(w) = &mut self.last_window {
                w.maximized = true;
            }
            return;
        }
        let Ok(pos) = self.window.outer_position() else { return };
        let size = self.window.inner_size();
        self.last_window = Some(SavedWindow { x: pos.x, y: pos.y, width: size.width, height: size.height, maximized: false });
    }

    fn save_session(&self) {
        if self.shared.safe_mode {
            return; // сеанс до сбоя остаётся нетронутым для следующего обычного запуска
        }
        let tabs = self
            .tabs
            .iter()
            .map(|t| {
                let url = if t.url.starts_with(pages::START_URL) || t.url.starts_with(pages::WELCOME_URL) { String::new() } else { t.url.clone() };
                SavedTab { url, title: Self::tab_title(t) }
            })
            .collect();
        let session = Session { tabs, active: self.index(self.active).unwrap_or(0), window: self.last_window };
        let _ = store::save_json(&Settings::dir().join("session.json"), &session);
    }

    // ───────────────────────── память ─────────────────────────

    fn mem_counter_on(&self) -> bool {
        self.shared.settings.read().map(|s| s.mem_counter).unwrap_or(false)
    }

    fn poll_memory(&mut self) {
        let memory_open = matches!(self.popup, Some((PopupKind::Memory, _)));
        self.next_mem_poll = Instant::now() + if memory_open { MEM_POLL_OPEN } else { MEM_POLL };
        if !self.mem_counter_on() && !memory_open {
            let _ = self.bar.evaluate_script("window.atom && atom.setMemory(null)");
            return;
        }
        let usage = memory::sample(&self.bar);
        if let Some(usage) = usage {
            let _ = self.bar.evaluate_script(&format!("window.atom && atom.setMemory({})", memory::mb(usage.total())));
        }
        // Звук на вкладках — для значка в полосе вкладок.
        let mut changed = false;
        let now = Instant::now();
        for t in &mut self.tabs {
            let audio = t.view.as_ref().is_some_and(engine::playing_audio);
            changed |= audio != t.audio;
            t.audio = audio;
            if audio {
                t.last_audio = Some(now);
            }
        }
        if changed {
            self.push_tabs();
            self.apply_efficiency(); // звук начался или кончился
        }
        // Память по каждой вкладке — эксперимент (K2): вызов движка, который ронял Atom.
        // Без него окно памяти показывает итог по частям, вкладки — без мегабайт.
        let per_tab = self.shared.settings().mem_per_tab && !self.shared.safe_mode;
        if memory_open && !per_tab {
            if let (Some(u), Some((PopupKind::Memory, popup))) = (usage, &self.popup) {
                let tabs: Vec<_> = self
                    .tabs
                    .iter()
                    .map(|t| serde_json::json!({ "id": t.id, "title": Self::tab_title(t), "letter": Self::tab_letter(t), "mb": null, "asleep": t.stage == Stage::Asleep, "active": t.id == self.active }))
                    .collect();
                let data = serde_json::json!({ "total": memory::mb(u.total()), "app": memory::mb(u.app), "engine": memory::mb(u.engine), "pages": memory::mb(u.pages), "tabs": tabs });
                let _ = popup.evaluate_script(&format!("window.atomMemory && atomMemory({})", pages::script_json(&data)));
                let (w, _) = logical_size(&self.window);
                let _ = popup.set_bounds(popup_bounds(w, PopupKind::Memory, self.tabs.len() + 3));
            }
        }
        if memory_open && per_tab && !self.mem_detail_pending {
            self.mem_detail_pending = true;
            let _ = std::fs::write(mem_probe_path(), b"1");
            let proxy = self.proxy.clone();
            engine::frame_memory(&self.bar, move |frames, other| {
                let _ = proxy.send_event(UserEvent::MemoryDetail(frames, other));
            });
        }
    }

    /// Окно памяти: строка на каждую вкладку с памятью её процессов.
    fn on_memory_detail(&mut self, frames: Vec<(u32, u64)>, other: u64) {
        self.mem_detail_pending = false;
        let _ = std::fs::remove_file(mem_probe_path());
        let mut assigned = 0u64;
        let mut bar_mem = 0u64;
        for t in &mut self.tabs {
            t.mem = 0;
        }
        for (frame, bytes) in &frames {
            if Some(*frame) == self.bar_frame {
                bar_mem += bytes;
                assigned += bytes;
            } else if let Some(t) = self.tabs.iter_mut().find(|t| t.view.is_some() && t.frame_id == Some(*frame)) {
                t.mem += bytes;
                assigned += bytes;
            }
        }
        let unassigned: u64 = frames.iter().map(|(_, b)| b).sum::<u64>() - assigned;
        let app = memory::private_working_set(std::process::id()) + bar_mem;
        let engine_mem = other + unassigned;
        let tabs: Vec<_> = self
            .tabs
            .iter()
            .map(|t| {
                serde_json::json!({
                    "id": t.id,
                    "title": Self::tab_title(t),
                    "letter": Self::tab_letter(t),
                    "mb": memory::mb(t.mem),
                    "asleep": t.stage == Stage::Asleep,
                    "active": t.id == self.active,
                })
            })
            .collect();
        let total = app + engine_mem + self.tabs.iter().map(|t| t.mem).sum::<u64>();
        let data = serde_json::json!({ "total": memory::mb(total), "app": memory::mb(app), "engine": memory::mb(engine_mem), "tabs": tabs });
        let rows = self.tabs.len() + 2;
        if let Some((PopupKind::Memory, popup)) = &self.popup {
            let _ = popup.evaluate_script(&format!("window.atomMemory && atomMemory({})", pages::script_json(&data)));
            let (w, _) = logical_size(&self.window);
            let _ = popup.set_bounds(popup_bounds(w, PopupKind::Memory, rows));
        }
    }

    // ───────────────────────── всплывающие окна ─────────────────────────

    fn toggle_popup(&mut self, kind: PopupKind) {
        let same = matches!(&self.popup, Some((k, _)) if *k == kind);
        self.close_popup();
        if same {
            return;
        }
        let (w, _) = logical_size(&self.window);
        let lang = self.language();
        let html = match kind {
            PopupKind::Memory => pages::memory(&self.token, &lang),
            PopupKind::Menu => {
                let url = self.active_view().and_then(|v| v.url().ok()).unwrap_or_default();
                let awake = if url.starts_with("http") { self.shared.settings().keeps_awake(&url).to_string() } else { "null".into() };
                pages::menu(&self.token, &lang).replace("__ATOM_AWAKE__", &awake)
            }
            PopupKind::Suggest => pages::suggest(&self.token, &lang),
            PopupKind::Confirm => {
                let Some((_, ask)) = &self.confirming else { return };
                pages::confirm(&self.token, &lang, &self.confirm_data(ask))
            }
            PopupKind::Downloads => pages::dlpanel(&self.token, &lang, &self.download_panel_data()),
            PopupKind::Permission => {
                let Some((_, ask)) = &self.asking_perm else { return };
                let data = serde_json::json!({
                    "kind": permissions::kind_id(ask.kind),
                    "origin": permissions::origin(&ask.uri).unwrap_or_default(),
                    "remember": permissions::remember_by_default(ask.kind),
                });
                pages::perm(&self.token, &lang, &data)
            }
        };
        let args = pages::STARTED_ARGS.get().cloned().unwrap_or_default();
        let proxy = self.proxy.clone();
        let rows = if kind == PopupKind::Downloads { self.download_panel_rows() } else { self.tabs.len() + 2 };
        let bounds = if kind == PopupKind::Suggest { self.suggest_bounds() } else { popup_bounds(w, kind, rows) };
        let popup = windows_options(WebViewBuilder::new_with_web_context(&mut self.context), &args, Theme::Dark)
            .with_bounds(bounds)
            .with_html(html)
            .with_background_color((10, 10, 10, 255))
            .with_ipc_handler(move |req| {
                let _ = proxy.send_event(UserEvent::Message { from: Source::Popup, trusted: true, text: req.into_body() });
            })
            // Подсказки появляются посреди набора: фокус должен остаться в адресной строке.
            // Остальным окнам фокус даётся ниже явно.
            .with_focused(false)
            .build_as_child(&self.window);
        if let Ok(popup) = popup {
            if kind == PopupKind::Suggest {
                testhooks::log("suggest-popup");
            }
            if kind != PopupKind::Suggest {
                let _ = popup.focus(); // подсказки фокус не забирают: человек печатает
            }
            self.popup = Some((kind, popup));
            let js = match kind {
                PopupKind::Memory => "atom.setMemoryOpen(true)",
                PopupKind::Menu => "atom.setMenuOpen(true)",
                PopupKind::Suggest | PopupKind::Confirm | PopupKind::Downloads | PopupKind::Permission => "0",
            };
            let _ = self.bar.evaluate_script(&format!("window.atom && {js}"));
            if kind == PopupKind::Memory {
                self.next_mem_poll = Instant::now();
            }
        }
    }

    fn close_popup(&mut self) {
        if let Some((kind, _)) = self.popup.take() {
            if kind == PopupKind::Confirm {
                // Окно закрылось не кнопкой «Сохранить» — файл не сохраняется.
                if let Some((tab, ask)) = self.confirming.take() {
                    testhooks::log(&format!("confirm-closed url={}", ask.url));
                    engine::cancel_download(ask);
                    self.drop_blank_popup(tab, None);
                }
                let p = self.proxy.clone();
                let _ = p.send_event(UserEvent::DownloadAsk); // следующая в очереди
            }
            if kind == PopupKind::Permission {
                // Окно закрыли, не ответив: запрещаем без запоминания, сайт спросит снова.
                if let Some((_, ask)) = self.asking_perm.take() {
                    testhooks::log(&format!("perm-dismiss kind={} uri={}", permissions::kind_id(ask.kind), ask.uri));
                    engine::finish_permission(ask, false, false);
                }
                let _ = self.proxy.send_event(UserEvent::PermissionAsk);
                let _ = self.proxy.send_event(UserEvent::DownloadAsk);
            }
            if kind == PopupKind::Suggest {
                self.suggestions.clear();
                return; // фокус остаётся в адресной строке
            }
            let _ = self.bar.evaluate_script("window.atom && (atom.setMemoryOpen(false), atom.setMenuOpen(false))");
            self.with_active_view(|v| {
                let _ = v.focus();
            });
        }
    }

    // ───────────────────────── подсказки адресной строки ─────────────────────────

    /// Набранный текст: `x,ширина|текст`. Пусто — убрать подсказки.
    fn on_suggest(&mut self, arg: &str) {
        let (geo, text) = arg.split_once('|').unwrap_or(("", arg));
        if let Some((x, w)) = geo.split_once(',') {
            self.suggest_at = (x.parse().unwrap_or(0.0), w.parse().unwrap_or(400.0));
        }
        self.suggest_close_at = None;
        self.suggest_sel = -1;
        let list = if text.trim().is_empty() {
            Vec::new()
        } else {
            let marks = self.shared.bookmarks.lock().map(|b| b.items().to_vec()).unwrap_or_default();
            self.shared.history.lock().map(|h| suggest::suggest(text, &marks, h.visits(), store::now(), 6)).unwrap_or_default()
        };
        if list.is_empty() {
            self.close_suggest();
            return;
        }
        self.suggestions = list;
        let data = serde_json::to_value(&self.suggestions).unwrap_or_default();
        let _ = self.bar.evaluate_script(&format!("window.atom && atom.setSuggest({})", pages::script_json(&data)));
        if matches!(self.popup, Some((PopupKind::Suggest, _))) {
            self.push_suggest_popup();
        } else {
            // Список покажет сама страница подсказок, когда загрузится (suggest_ready).
            self.toggle_popup(PopupKind::Suggest);
        }
    }

    fn suggest_bounds(&self) -> Rect {
        let n = self.suggestions.len().max(1) as f64;
        let (x, w) = self.suggest_at;
        Rect { position: LogicalPosition::new(x.max(0.0), BAR_HEIGHT + 2.0).into(), size: ViewSize::new(w.max(280.0), 14.0 + 48.0 * n).into() }
    }

    fn push_suggest_popup(&self) {
        if let Some((PopupKind::Suggest, popup)) = &self.popup {
            let data = serde_json::to_value(&self.suggestions).unwrap_or_default();
            let _ = popup.set_bounds(self.suggest_bounds());
            let _ = popup.evaluate_script(&format!("window.atomSuggest && atomSuggest({}, {})", pages::script_json(&data), self.suggest_sel));
        }
    }

    fn close_suggest(&mut self) {
        if matches!(self.popup, Some((PopupKind::Suggest, _))) {
            self.close_popup();
        }
        self.suggestions.clear();
        let _ = self.bar.evaluate_script("window.atom && atom.setSuggest([])");
    }

    // ───────────────────────── режим эффективности и нехватка памяти ─────────────────────────

    /// Режим эффективности: свёрнутому Atom — всем процессам движка, пока ничего не играет.
    /// Если играет звук — только самому atom.exe: звук и видео идут через движок.
    /// (Список процессов берём синхронно — тот же вызов, что у счётчика памяти.)
    fn apply_efficiency(&self) {
        if disabled("eff") || self.shared.safe_mode {
            return;
        }
        let s = self.shared.settings();
        let audio = self.tabs.iter().any(|t| t.audio);
        power::set_eco(std::process::id(), s.efficiency && self.hidden);
        let eco = s.efficiency && self.hidden && !audio;
        for pid in memory::engine_pids(&self.bar) {
            power::set_eco(pid, eco);
        }
    }

    fn start_low_memory_watch(&mut self) {
        if self.low_memory_watch {
            return;
        }
        self.low_memory_watch = true;
        let proxy = self.proxy.clone();
        power::spawn_low_memory_watch(move || {
            let _ = proxy.send_event(UserEvent::LowMemory);
        });
    }

    /// Памяти в системе мало (занято больше 88%)? Тогда усыпить фоновые вкладки сразу.
    fn check_memory_pressure(&mut self) {
        if self.shared.settings().sleep_on_low_memory && power::memory_load() >= power::PRESSURE_PERCENT {
            self.unload_background();
        }
    }

    /// Выгрузить все фоновые вкладки (кроме играющих звук, если так настроено).
    fn unload_background(&mut self) {
        let s = self.shared.settings();
        let downloading = self.downloading_tabs();
        let now = Instant::now();
        let mut changed = false;
        for t in &mut self.tabs {
            if t.id == self.active || t.view.is_none() || Self::held(t, &s, &downloading, now) {
                continue;
            }
            t.view = None;
            t.stage = Stage::Asleep;
            t.next_check = None;
            t.mem = 0;
            changed = true;
        }
        if changed {
            self.push_tabs();
        }
    }

    // ───────────────────────── загрузки ─────────────────────────

    /// Следующая загрузка из очереди: подтверждение (для программ), место, приём.
    /// Пока открыто окно подтверждения, остальные ждут.
    fn next_download_ask(&mut self) {
        while self.confirming.is_none() && self.asking_perm.is_none() {
            let Some((tab, ask)) = self.download_asks.borrow_mut().pop_front() else { return };
            let name = file_name(&ask.path, &ask.url);
            testhooks::log(&format!("download-ask tab={tab} url={} name={name}", ask.url));
            if self.shared.settings().confirm_programs && atom_core::download::is_program(&name) {
                self.confirming = Some((tab, ask));
                self.toggle_popup(PopupKind::Confirm);
                if matches!(self.popup, Some((PopupKind::Confirm, _))) {
                    testhooks::log(&format!("confirm-shown name={name}"));
                    if testhooks::get().confirm.is_some() {
                        self.test_confirm_at = Some(Instant::now() + Duration::from_millis(1500));
                    }
                } else if let Some((tab, ask)) = self.confirming.take() {
                    // Окно не открылось — безопаснее не сохранять.
                    engine::cancel_download(ask);
                    self.drop_blank_popup(tab, None);
                    continue;
                }
                return;
            }
            self.accept_download(tab, ask);
        }
    }

    /// Ответ в окне подтверждения.
    fn on_confirm(&mut self, save: bool) {
        let Some((tab, ask)) = self.confirming.take() else { return };
        testhooks::log(&format!("confirm-{} url={}", if save { "save" } else { "cancel" }, ask.url));
        self.close_popup();
        if save {
            self.accept_download(tab, ask);
        } else {
            engine::cancel_download(ask);
            self.drop_blank_popup(tab, None);
        }
        let _ = self.proxy.send_event(UserEvent::PermissionAsk);
    }

    /// Следующий запрос разрешения: только от активной вкладки, по одному, и пока не
    /// открыто окно подтверждения загрузки. Остальные ждут, пока их вкладку откроют.
    fn next_perm_ask(&mut self) {
        if self.asking_perm.is_some() || self.confirming.is_some() {
            return;
        }
        let pending: Vec<_> = self.perm_asks.borrow_mut().drain(..).collect();
        let mut keep = VecDeque::new();
        for (tab, ask) in pending {
            if self.index(tab).is_none() {
                engine::finish_permission(ask, false, false); // вкладку уже закрыли
                continue;
            }
            match permissions::policy(ask.kind, &ask.uri, pages::ORIGIN) {
                permissions::Policy::Deny => {
                    testhooks::log(&format!("perm-deny-auto kind={} uri={}", permissions::kind_id(ask.kind), ask.uri));
                    engine::finish_permission(ask, false, false);
                }
                permissions::Policy::Engine => engine::finish_permission_default(ask),
                permissions::Policy::Ask if tab == self.active && self.asking_perm.is_none() => {
                    testhooks::log(&format!("perm-ask kind={} uri={} user={}", permissions::kind_id(ask.kind), ask.uri, ask.user_initiated));
                    self.asking_perm = Some((tab, ask));
                }
                permissions::Policy::Ask => keep.push_back((tab, ask)),
            }
        }
        self.perm_asks.borrow_mut().extend(keep);
        if self.asking_perm.is_some() {
            self.toggle_popup(PopupKind::Permission);
            if !matches!(self.popup, Some((PopupKind::Permission, _))) {
                if let Some((_, ask)) = self.asking_perm.take() {
                    engine::finish_permission(ask, false, false); // окно не открылось — не разрешаем
                }
            } else if testhooks::get().perm.is_some() {
                self.test_perm_at = Some(Instant::now() + Duration::from_millis(1500));
            }
        }
    }

    fn on_perm_answer(&mut self, allow: bool, remember: bool) {
        let Some((_, ask)) = self.asking_perm.take() else { return };
        testhooks::log(&format!("perm-answer kind={} allow={allow} remember={remember} uri={}", permissions::kind_id(ask.kind), ask.uri));
        engine::finish_permission(ask, allow, remember);
        self.close_popup();
        let _ = self.proxy.send_event(UserEvent::PermissionAsk);
        let _ = self.proxy.send_event(UserEvent::DownloadAsk);
    }

    /// Попросить у движка сохранённые решения и показать их в открытых настройках.
    fn refresh_permissions(&self) {
        let p = self.proxy.clone();
        engine::list_permissions(&self.bar, move |list| {
            let _ = p.send_event(UserEvent::PermissionList(list));
        });
    }

    fn push_permissions(&self, list: Vec<(i32, String, bool)>) {
        testhooks::log(&format!("perm-list n={}", list.len()));
        let rows: Vec<_> = list
            .iter()
            .filter(|(k, _, _)| *k != permissions::AUTOPLAY)
            .map(|(k, o, allow)| serde_json::json!({ "kind": k, "id": permissions::kind_id(*k), "origin": o, "allow": allow }))
            .collect();
        let js = format!("window.atom && atom.setPermissions && atom.setPermissions({})", pages::script_json(&serde_json::json!(rows)));
        for t in &self.tabs {
            if t.url.starts_with(pages::SETTINGS_URL) {
                if let Some(v) = &t.view {
                    let _ = v.evaluate_script(&js);
                }
            }
        }
    }

    /// Принять загрузку: место — из «Сохранить как» (если включено) или папка «Загрузки».
    fn accept_download(&mut self, tab: u64, ask: engine::DownloadAsk) {
        let path = if self.shared.settings().ask_save_path {
            testhooks::log(&format!("save-dialog name={}", file_name(&ask.path, &ask.url)));
            let all = match self.language().as_str() {
                "ru" => "Все файлы",
                "uk" => "Усі файли",
                _ => "All files",
            };
            savedlg::ask(main_hwnd(&self.window), &ask.path, all)
        } else {
            Some(ask.path.clone())
        };
        let Some(path) = path else {
            testhooks::log(&format!("save-dialog-cancel url={}", ask.url));
            engine::cancel_download(ask);
            self.drop_blank_popup(tab, None);
            return;
        };
        let id = self.next_download_id;
        self.next_download_id += 1;
        let url = ask.url.clone();
        let total = ask.total;
        let p = self.proxy.clone();
        let handle = engine::finish_download(ask, &path, move |ev| {
            let _ = p.send_event(match ev {
                engine::DownloadEvent::Progress(got, total) => UserEvent::DownloadProgress(id, got, total),
                engine::DownloadEvent::Done(ok, path) => UserEvent::DownloadFinished(id, ok, path),
            });
        });
        if let Some(handle) = handle {
            self.download_ops.insert(id, handle);
        }
        testhooks::log(&format!("download-started tab={tab} url={url} path={}", path.display()));
        let page = self.tabs.iter().find(|t| t.id == tab).map(|t| t.url.clone()).unwrap_or_default();
        let host = atom_core::download::host(&page).or_else(|| atom_core::download::host(&url)).unwrap_or_default();
        let item = Download {
            id,
            name: file_name(&path, &url),
            url: url.clone(),
            path: path.to_string_lossy().into_owned(),
            state: "progress",
            time: store::now(),
            tab,
            host,
            got: 0,
            total,
        };
        if let Ok(mut d) = self.shared.downloads.lock() {
            d.push(item);
        }
        self.drop_blank_popup(tab, Some(url));
        self.push_downloads();
        self.refresh_internal(pages::DOWNLOADS_URL);
        // Каждую загрузку видно сразу: панель открывается сама.
        if matches!(self.popup, Some((PopupKind::Downloads, _))) {
            self.push_download_panel();
        } else {
            self.toggle_popup(PopupKind::Downloads);
        }
    }

    /// Окно сайта, которое сразу стало загрузкой, — пустая вкладка: убираем её, как Chrome.
    /// `park` — адрес идущей загрузки: панель движка прячется и живёт до её конца
    /// (с панелью закрылась бы и загрузка).
    fn drop_blank_popup(&mut self, tab: u64, park: Option<String>) {
        let blank = self
            .tabs
            .iter()
            .find(|t| t.id == tab)
            .is_some_and(|t| t.popup_blank && t.view.as_ref().is_none_or(|v| v.url().map(|u| u.is_empty() || u == "about:blank").unwrap_or(true)));
        if !blank {
            return;
        }
        testhooks::log(&format!("close-blank tab={tab}"));
        if let Some(t) = self.tabs.iter_mut().find(|t| t.id == tab) {
            t.url.clear(); // не попадёт в «Вернуть закрытую вкладку»
            if let (Some(url), Some(view)) = (park, t.view.take()) {
                let _ = view.set_visible(false);
                self.parked.push((url, view));
            }
        }
        self.close_tab(tab);
    }

    fn on_download_progress(&mut self, id: u64, got: u64, total: Option<u64>) {
        if let Ok(mut d) = self.shared.downloads.lock() {
            if let Some(item) = d.iter_mut().find(|i| i.id == id) {
                item.got = got;
                if total.is_some() {
                    item.total = total;
                }
                if item.total.is_some_and(|t| t > 0 && got >= t) {
                    self.download_held.entry(id).or_insert(Some(Instant::now()));
                }
            }
        }
        self.push_download_panel();
    }

    fn on_download_finished(&mut self, id: u64, ok: bool, path: Option<PathBuf>) {
        self.download_ops.remove(&id);
        self.download_held.remove(&id);
        let mut url = String::new();
        if let Ok(mut d) = self.shared.downloads.lock() {
            if let Some(item) = d.iter_mut().find(|i| i.id == id) {
                url = item.url.clone();
                item.state = if ok { "done" } else { "failed" };
                if ok && item.total.is_none() {
                    item.total = Some(item.got);
                }
                if let Some(p) = path.filter(|_| ok) {
                    item.path = p.to_string_lossy().into_owned();
                    if let Some(n) = p.file_name() {
                        item.name = n.to_string_lossy().into_owned();
                    }
                }
            }
        }
        testhooks::log(&format!("download-finished ok={ok} url={url}"));
        self.parked.retain(|(u, _)| *u != url);
        self.push_downloads();
        self.push_download_panel();
        self.refresh_internal(pages::DOWNLOADS_URL);
    }

    fn confirm_data(&self, ask: &engine::DownloadAsk) -> serde_json::Value {
        serde_json::json!({ "name": file_name(&ask.path, &ask.url), "host": atom_core::download::host(&ask.url), "size": ask.total })
    }

    /// Последние 5 загрузок для панели, новые сверху.
    fn download_panel_data(&self) -> serde_json::Value {
        let d = self.shared.downloads.lock().map(|d| d.iter().rev().take(5).cloned().collect::<Vec<_>>()).unwrap_or_default();
        serde_json::to_value(d).unwrap_or_default()
    }

    fn download_panel_rows(&self) -> usize {
        self.shared.downloads.lock().map(|d| d.len().min(5)).unwrap_or(1)
    }

    fn push_download_panel(&self) {
        if let Some((PopupKind::Downloads, popup)) = &self.popup {
            let data = self.download_panel_data();
            let _ = popup.evaluate_script(&format!("window.atom && atom.setList({})", pages::script_json(&data)));
            let (w, _) = logical_size(&self.window);
            let _ = popup.set_bounds(popup_bounds(w, PopupKind::Downloads, self.download_panel_rows()));
        }
    }

    fn push_downloads(&self) {
        let (active, total) =
            self.shared.downloads.lock().map(|d| (d.iter().filter(|i| matches!(i.state, "progress" | "check")).count(), d.len())).unwrap_or((0, 0));
        let _ = self.bar.evaluate_script(&format!("window.atom && atom.setDownloads({active}, {total})"));
    }

    fn open_download(&self, id: u64, show_in_folder: bool) {
        let Some(path) = self.shared.downloads.lock().ok().and_then(|d| d.iter().find(|i| i.id == id && i.state == "done").map(|i| i.path.clone())) else {
            return;
        };
        let mut cmd = std::process::Command::new("explorer.exe");
        if show_in_folder {
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.raw_arg(format!("/select,\"{path}\""));
            }
        } else {
            cmd.arg(&path);
        }
        let _ = cmd.spawn();
    }

    /// Обновить внутреннюю страницу, если она открыта (например, список загрузок).
    fn refresh_internal(&self, url: &str) {
        for t in &self.tabs {
            if t.url.starts_with(url) {
                if let Some(v) = &t.view {
                    let _ = v.reload();
                }
            }
        }
    }

    // ───────────────────────── настройки ─────────────────────────

    fn language(&self) -> String {
        self.shared.settings().ui_language().to_string()
    }

    fn update_settings(&self, f: impl FnOnce(&mut Settings)) {
        if let Ok(mut s) = self.shared.settings.write() {
            f(&mut s);
            let _ = s.save();
        }
    }

    /// Изменение настройки со страницы настроек: `ключ=значение`.
    fn set_option(&mut self, arg: &str) {
        let (key, value) = arg.split_once('=').unwrap_or((arg, ""));
        let on = value == "true";
        let mut known = true;
        self.update_settings(|s| match key {
            "engine" => s.search_engine = SearchEngine::from_id(value).or(s.search_engine),
            "language" => s.language = matches!(value, "ru" | "uk" | "en").then(|| value.to_string()),
            "startup" => s.startup = if value == "new" { "new".into() } else { "restore".into() },
            "dark_sites" if matches!(value, "off" | "native" | "all") => s.dark_sites = value.to_string(),
            "no_autoplay" => s.no_autoplay = on,
            "reduce_motion" => s.reduce_motion = on,
            "mem_counter" => s.mem_counter = on,
            "auto_update" => s.auto_update = on,
            "keep_audio_awake" => s.keep_audio_awake = on,
            "save_passwords" => s.save_passwords = on,
            "autofill" => s.autofill = on,
            "sleep_minutes" => s.sleep_minutes = value.parse().ok().filter(|m| [0, 1, 5, 15, 30].contains(m)).unwrap_or(s.sleep_minutes),
            "history_days" => s.history_days = value.parse().ok().filter(|d| [0, 30, 90].contains(d)).unwrap_or(s.history_days),
            "adblock" => s.adblock = on,
            "clean_links" => s.clean_links = on,
            "https_upgrade" => s.https_upgrade = on,
            "cookie_banners" => s.cookie_banners = on,
            "yt_ads" => s.yt_ads = on,
            "yt_shorts" => s.yt_shorts = on,
            "sponsorblock" => s.sponsorblock = on,
            "click_to_load" => s.click_to_load = on,
            "user_scripts" => s.user_scripts = on,
            "efficiency" => s.efficiency = on,
            "sleep_on_low_memory" => s.sleep_on_low_memory = on,
            "shared_processes" => s.shared_processes = on,
            "freeze_seconds" => s.freeze_seconds = value.parse().ok().filter(|v| sleep::FREEZE_CHOICES.contains(v)).unwrap_or(s.freeze_seconds),
            "mem_per_tab" => s.mem_per_tab = on,
            "ask_save_path" => s.ask_save_path = on,
            "confirm_programs" => s.confirm_programs = on,
            _ => known = false,
        });
        if !known {
            return;
        }
        let s = self.shared.settings();
        match key {
            "language" => {
                // Перерисовать панель и открытые внутренние страницы на новом языке.
                let _ = self.bar.load_html(&pages::bar(&self.token, s.ui_language()));
                for t in &self.tabs {
                    if pages::is_internal(&t.url) {
                        if let Some(v) = &t.view {
                            let _ = v.reload();
                        }
                    }
                }
            }
            "dark_sites" => {
                // «Выкл» и «Где есть своя» применяются сразу, «Все сайты» — после перезапуска.
                for t in &self.tabs {
                    if let Some(v) = &t.view {
                        set_site_theme(v, s.dark_mode());
                    }
                }
            }
            "save_passwords" | "autofill" => engine::configure_profile(&self.bar, password_autosave(&s), s.autofill),
            "mem_counter" => {
                self.next_mem_poll = Instant::now();
                if !on {
                    let _ = self.bar.evaluate_script("window.atom && atom.setMemory(null)");
                    self.close_popup();
                }
            }
            "adblock" => {
                for t in &self.tabs {
                    if let Some(v) = &t.view {
                        engine::set_blocking(v, on);
                    }
                }
                if on {
                    self.ensure_filters();
                } else if let Ok(mut b) = self.shared.blocker.write() {
                    *b = None; // память движка освобождается сразу (правило 4)
                }
                self.apply_modules();
                self.push_shield();
            }
            "cookie_banners" | "yt_ads" | "yt_shorts" | "sponsorblock" | "click_to_load" | "user_scripts" => self.apply_modules(),
            "efficiency" => self.apply_efficiency(),
            "sleep_on_low_memory" => {
                if on {
                    self.start_low_memory_watch();
                    self.check_memory_pressure();
                }
            }
            "sleep_minutes" | "keep_audio_awake" | "freeze_seconds" => {
                // Пересчитать расписание сна фоновых вкладок по новым правилам.
                let now = Instant::now();
                for t in &mut self.tabs {
                    if t.id != self.active && t.view.is_some() {
                        t.next_check = Some(now);
                    }
                }
            }
            _ => {}
        }
        let needed = pages::restart_needed(&s);
        self.with_active_view(|v| {
            let _ = v.evaluate_script(&format!("window.atomRestartNeeded && atomRestartNeeded({needed})"));
        });
    }

    // ───────────────────────── модули ─────────────────────────

    fn build_module_js(&self) -> String {
        if self.shared.safe_mode {
            return String::new();
        }
        let s = self.shared.settings();
        let user = if s.user_scripts { modules::load_user_scripts() } else { String::new() };
        modules::page_script(&s, s.ui_language(), &user)
    }

    /// Пересобрать скрипт модулей и поставить его всем живым вкладкам.
    /// Работает со следующей загрузки страницы.
    fn apply_modules(&mut self) {
        self.module_js = self.build_module_js();
        for t in &self.tabs {
            if let Some(v) = &t.view {
                engine::set_document_script(v, &self.module_js, &t.script);
            }
        }
    }

    fn ensure_filters(&mut self) {
        if self.shared.safe_mode {
            return;
        }
        let loaded = self.shared.blocker.read().map(|b| b.is_some()).unwrap_or(false);
        if self.filters_loading || loaded {
            return;
        }
        self.filters_loading = true;
        let proxy = self.proxy.clone();
        let updated = self.shared.settings().filters_updated;
        modules::spawn_filters(updated, move |event| {
            let _ = proxy.send_event(UserEvent::Filters(event));
        });
    }

    fn blocker(&self) -> Option<Arc<Blocker>> {
        if !self.shared.settings.read().map(|s| s.adblock).unwrap_or(false) {
            return None;
        }
        self.shared.blocker.read().ok().and_then(|b| b.clone())
    }

    /// Страница только началась и просит CSS, который прячет рекламу на этом сайте.
    fn inject_page_css(&mut self, id: u64) {
        let Some(blocker) = self.blocker() else { return };
        let s = self.shared.settings();
        let Some(tab) = self.tabs.iter_mut().find(|t| t.id == id) else { return };
        let Some(url) = tab.view.as_ref().and_then(|v| v.url().ok()) else { return };
        if !url.starts_with("http") || s.adblock_allowed(&filters::host(&url)) {
            tab.cosmetic = None;
            return;
        }
        let (css, exceptions, generichide) = blocker.page_css(&url);
        tab.cosmetic = Some((exceptions, generichide));
        if let Some(v) = &tab.view {
            add_css(v, &css);
        }
    }

    /// Страница загрузилась и прислала свои классы и id: прячем рекламу по общим правилам.
    fn inject_generic_css(&mut self, id: u64, names: &str) {
        let Some(blocker) = self.blocker() else { return };
        let Some(tab) = self.tabs.iter().find(|t| t.id == id) else { return };
        let Some((exceptions, generichide)) = &tab.cosmetic else { return };
        if *generichide {
            return;
        }
        let css = blocker.generic_css(names, exceptions);
        if let Some(v) = &tab.view {
            add_css(v, &css);
        }
    }

    /// Щит на панели: сколько заблокировано на странице и выключена ли блокировка на сайте.
    fn push_shield(&self) {
        let s = self.shared.settings();
        let tab = self.tabs.iter().find(|t| t.id == self.active);
        let url = tab.and_then(|t| t.view.as_ref()).and_then(|v| v.url().ok()).or_else(|| tab.map(|t| t.url.clone())).unwrap_or_default();
        let js = if !s.adblock || !url.starts_with("http") {
            "atom.setShield(null)".to_string()
        } else {
            let off = s.adblock_allowed(&filters::host(&url));
            let n = tab.map(|t| t.net.blocked.load(Ordering::Relaxed)).unwrap_or(0);
            format!("atom.setShield({{n: {n}, off: {off}}})")
        };
        let _ = self.bar.evaluate_script(&format!("window.atom && atom.setShield && {js}"));
    }

    /// Кнопка-щит: выключить или включить блокировку на этом сайте и перезагрузить.
    fn toggle_site_blocking(&mut self) {
        let Some(url) = self.active_view().and_then(|v| v.url().ok()) else { return };
        if !url.starts_with("http") {
            return;
        }
        let host = filters::host(&url);
        self.update_settings(|s| {
            if let Some(i) = s.adblock_allow.iter().position(|h| *h == host) {
                s.adblock_allow.remove(i);
            } else {
                s.adblock_allow.push(host.clone());
            }
        });
        self.push_shield();
        self.with_active_view(|v| {
            let _ = v.reload();
        });
    }

    /// «Всегда HTTPS»: если HTTPS-версия не открылась — один раз возвращаемся на HTTP.
    fn on_nav_done(&mut self, id: u64, ok: bool, cancelled: bool) {
        if cancelled {
            return;
        }
        let Some(tab) = self.tabs.iter().find(|t| t.id == id) else { return };
        let upgraded = tab.net.upgraded.lock().ok().and_then(|mut u| u.take());
        if ok {
            return;
        }
        if let Some(http) = upgraded {
            if let Ok(mut set) = self.shared.http_ok.lock() {
                set.insert(filters::host(&http));
            }
            if let Some(v) = &tab.view {
                let _ = v.load_url(&http);
            }
        }
    }

    // ───────────────────────── обновления ─────────────────────────

    /// Проверка обновлений в отдельном потоке: при запуске или по кнопке в настройках.
    fn check_updates(&self, manual: bool) {
        let proxy = self.proxy.clone();
        updater::spawn_check(manual, move |checked, found| {
            let _ = proxy.send_event(UserEvent::UpdateChecked(checked, found, manual));
        });
    }

    fn on_update_checked(&mut self, checked: Option<u64>, found: Option<updater::Found>, manual: bool) {
        if let Some(time) = checked {
            self.update_settings(|s| s.last_update_check = time);
        }
        let (kind, version) = match (&checked, &found) {
            (None, _) => ("error", String::new()),
            (Some(_), None) => ("latest", String::new()),
            (Some(_), Some(updater::Found::Ready { version, .. })) => ("ready", version.clone()),
            (Some(_), Some(updater::Found::Available { version, .. })) => ("available", version.clone()),
        };
        if manual {
            let v = serde_json::to_string(&version).unwrap_or_else(|_| "\"\"".into());
            self.with_active_view(|view| {
                let _ = view.evaluate_script(&format!("window.atomUpdateStatus && atomUpdateStatus('{kind}', {v})"));
            });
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
}

/// Решение о навигации главного кадра (вызывает движок до перехода).
/// HTTP → HTTPS и ссылки без слежки: отменяем переход и открываем исправленный адрес.
fn navigation_allowed(id: u64, url: &str, shared: &Shared, net: &TabNet, proxy: &EventLoopProxy<UserEvent>) -> bool {
    if url.starts_with(pages::ORIGIN) || !url.starts_with("http") {
        net.doc_seq.fetch_add(1, Ordering::Relaxed);
        return true;
    }
    let (https, clean) = shared.settings.read().map(|s| (s.https_upgrade, s.clean_links)).unwrap_or((false, false));
    let http_ok = shared.http_ok.lock().map(|s| s.contains(&filters::host(url))).unwrap_or(true);
    let upgraded = net.upgraded.lock().ok().and_then(|u| u.clone());
    let (nav, mark_http) = navigation::decide(url, https, clean, http_ok, upgraded.as_deref());
    testhooks::log(&format!("nav tab={id} url={url} -> {nav:?}"));
    if mark_http {
        // Сервер сам вернул сайт на HTTP: больше не повышаем, иначе вечный цикл (C2).
        if let Ok(mut set) = shared.http_ok.lock() {
            set.insert(filters::host(url));
        }
        if let Ok(mut u) = net.upgraded.lock() {
            *u = None;
        }
    }
    match nav {
        Nav::Upgrade(secure) => {
            if let Ok(mut u) = net.upgraded.lock() {
                *u = Some(url.to_string());
            }
            let _ = proxy.send_event(UserEvent::Redirect(id, secure));
            false
        }
        Nav::Clean(cleaned) => {
            let _ = proxy.send_event(UserEvent::Redirect(id, cleaned));
            false
        }
        Nav::Allow => {
            if let Ok(mut m) = net.main_url.lock() {
                *m = url.to_string();
            }
            net.doc_seq.fetch_add(1, Ordering::Relaxed);
            net.blocked.store(0, Ordering::Relaxed);
            let _ = proxy.send_event(UserEvent::Blocked(id));
            true
        }
    }
}

/// Решение о запросе страницы: блокировать ли рекламу или трекер.
fn should_block(id: u64, uri: &str, kind: &str, source: &str, shared: &Shared, net: &TabNet, proxy: &EventLoopProxy<UserEvent>) -> bool {
    if !uri.starts_with("http") || uri.starts_with(pages::ORIGIN) {
        return false;
    }
    let main = net.main_url.lock().map(|m| m.clone()).unwrap_or_default();
    let kind = if kind == "document" {
        if uri == main || uri == source {
            return false; // сама страница — никогда
        }
        "sub_frame"
    } else {
        kind
    };
    let page = if source.starts_with("http") { source } else { main.as_str() };
    if page.is_empty() || page.starts_with(pages::ORIGIN) {
        return false;
    }
    let host = filters::host(page);
    let enabled = shared.settings.read().map(|s| s.adblock && !s.adblock_allowed(&host)).unwrap_or(false);
    if !enabled {
        return false;
    }
    let Some(blocker) = shared.blocker.read().ok().and_then(|b| b.clone()) else { return false };
    if blocker.should_block(uri, page, kind) {
        testhooks::log(&format!("blocked tab={id} kind={kind} uri={uri}"));
        net.blocked.fetch_add(1, Ordering::Relaxed);
        let _ = proxy.send_event(UserEvent::Blocked(id));
        true
    } else {
        false
    }
}

/// Вставить CSS в страницу (через помощника, которого поставил скрипт модулей).
fn add_css(view: &WebView, css: &str) {
    if css.is_empty() {
        return;
    }
    let arg = serde_json::to_string(css).unwrap_or_default();
    let _ = view.evaluate_script(&format!("window.__atomAddCss && __atomAddCss({arg})"));
}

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

/// Аргументы движка (эконом-режим, тёмные сайты), тема и тонкие полосы прокрутки.
/// У всех веб-панелей аргументы одинаковые: у них общая папка данных.
#[cfg(windows)]
fn windows_options<'a>(builder: WebViewBuilder<'a>, args: &str, theme: Theme) -> WebViewBuilder<'a> {
    use wry::{ScrollBarStyle, WebViewBuilderExtWindows};
    builder.with_additional_browser_args(args).with_https_scheme(true).with_theme(theme).with_scroll_bar_style(ScrollBarStyle::FluentOverlay)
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
    Rect { position: LogicalPosition::new(0.0, 0.0).into(), size: ViewSize::new(width, BAR_HEIGHT).into() }
}

fn content_bounds(width: f64, height: f64) -> Rect {
    Rect { position: LogicalPosition::new(0.0, BAR_HEIGHT).into(), size: ViewSize::new(width, (height - BAR_HEIGHT).max(0.0)).into() }
}

/// Всплывающее окно под правым краем панели.
/// Имя файла загрузки: из пути, иначе из адреса.
fn file_name(path: &std::path::Path, url: &str) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| url.split(['?', '#']).next().unwrap_or("").rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or("download").to_string())
}

/// Окно Atom для «Сохранить как» (модальное к нему).
#[cfg(windows)]
fn main_hwnd(window: &Window) -> isize {
    use tao::platform::windows::WindowExtWindows;
    window.hwnd() as isize
}

#[cfg(not(windows))]
fn main_hwnd(_: &Window) -> isize {
    0
}

fn popup_bounds(width: f64, kind: PopupKind, rows: usize) -> Rect {
    let (w, h) = match kind {
        PopupKind::Memory => (360.0, (126.0 + 37.0 * rows as f64).clamp(230.0, 560.0)),
        PopupKind::Menu | PopupKind::Suggest => (290.0, 372.0),
        PopupKind::Confirm => (330.0, 268.0),
        PopupKind::Downloads => (350.0, 96.0 + 58.0 * rows.max(1) as f64),
        // У адресной строки, слева — как в Chrome: видно, какой сайт спрашивает.
        PopupKind::Permission => {
            return Rect {
                position: LogicalPosition::new(96.0_f64.min((width - 340.0).max(0.0)), BAR_HEIGHT + 6.0).into(),
                size: ViewSize::new(340.0, 236.0).into(),
            };
        }
    };
    Rect { position: LogicalPosition::new((width - w - 12.0).max(0.0), BAR_HEIGHT + 6.0).into(), size: ViewSize::new(w, h).into() }
}
