//! atom-bench — честные замеры Atom против Chrome и Brave на твоём компьютере.
//!
//! Для каждого браузера и сценария:
//! 1. запускаем браузер с чистым временным профилем и списком сайтов;
//! 2. ждём, пока страницы загрузятся;
//! 3. 30 секунд меряем окно на экране: память (как в Диспетчере задач) и процессор
//!    всего дерева процессов браузера;
//! 4. сворачиваем окно и 60 секунд меряем фон;
//! 5. закрываем браузер.
//!
//! Итог — таблица в консоли и файлы `atom-bench-…md` / `.csv` рядом с программой.
//!
//! Запуск: двойной щелчок или `atom-bench.exe [--quick] [--rounds N]`.

mod report;

use report::{Phase, Run};
use std::{path::PathBuf, time::Duration};

/// Сайты для сценария «6 сайтов»: видео, энциклопедия, новости с рекламой, код, соцсеть.
const SITES: &[&str] = &[
    "https://www.youtube.com/watch?v=jNQXAC9IVRw",
    "https://en.wikipedia.org/wiki/Rust_(programming_language)",
    "https://www.onet.pl/",
    "https://www.bbc.com/news",
    "https://github.com/Prokurennyy/Atom",
    "https://www.reddit.com/r/rust/",
];

#[derive(Clone, Copy)]
struct Timing {
    load: Duration,
    front: Duration,
    back: Duration,
}

#[derive(Clone)]
#[cfg_attr(not(windows), allow(dead_code))]
struct Browser {
    name: String,
    exe: PathBuf,
    kind: Kind,
}

#[derive(Clone, Copy, PartialEq)]
#[cfg_attr(not(windows), allow(dead_code))]
enum Kind {
    Atom { shared_processes: bool, efficiency: bool },
    Chromium,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let quick = args.iter().any(|a| a == "--quick");
    let rounds = args.iter().position(|a| a == "--rounds").and_then(|i| args.get(i + 1)).and_then(|n| n.parse::<usize>().ok()).unwrap_or(1).clamp(1, 10);
    let timing = if quick {
        Timing { load: Duration::from_secs(15), front: Duration::from_secs(15), back: Duration::from_secs(20) }
    } else {
        Timing { load: Duration::from_secs(25), front: Duration::from_secs(30), back: Duration::from_secs(60) }
    };

    println!("atom-bench {} — Atom против Chrome и Brave\n", env!("CARGO_PKG_VERSION"));
    let browsers = platform::find_browsers();
    if browsers.is_empty() {
        println!("Не нашёл ни одного браузера. Положи atom-bench рядом с Atom или установи Atom.");
        platform::pause();
        return;
    }
    for b in &browsers {
        println!("  нашёл: {} — {}", b.name, b.exe.display());
    }
    let scenarios: Vec<(&str, Vec<&str>)> = vec![("Пустой браузер", vec![]), ("6 сайтов", SITES.to_vec())];
    let per_run = timing.load + timing.front + timing.back + Duration::from_secs(10);
    let total = per_run * (browsers.len() * scenarios.len() * rounds) as u32;
    println!(
        "\nБудет {} прогонов, примерно {} мин. Браузеры будут сами открываться, сворачиваться и закрываться.\n\
         Пока идёт замер, не трогай компьютер и закрой тяжёлые программы (игры, торренты, видеоредакторы).\n\
         Нужен интернет. Твои обычные профили браузеров не трогаются: у каждого прогона свой временный профиль.\n",
        browsers.len() * scenarios.len() * rounds,
        total.as_secs().div_ceil(60)
    );

    let mut runs: Vec<Run> = Vec::new();
    for round in 1..=rounds {
        for (scenario, urls) in &scenarios {
            for b in &browsers {
                print!("[{}/{}] {} — {}: ", round, rounds, b.name, scenario);
                flush();
                match platform::run_once(b, urls, timing) {
                    Ok((front, back, processes)) => {
                        println!(
                            "на экране {} МБ / {:.1}% процессора, свёрнут {} МБ / {:.1}%",
                            report::mb(front.memory),
                            front.cpu_percent,
                            report::mb(back.memory),
                            back.cpu_percent
                        );
                        if back.cpu_percent >= 1.0 {
                            println!("      в фоне больше всех: {}", back.top);
                        }
                        runs.push(Run { browser: b.name.clone(), scenario: scenario.to_string(), front, back, processes });
                    }
                    Err(e) => println!("не получилось: {e}"),
                }
            }
        }
    }

    let summary = report::summarize(&runs);
    println!("\n{}", report::console_table(&summary));
    let stamp = platform::timestamp();
    let system = platform::system_info();
    let md = report::markdown(&summary, &runs, &system, rounds, quick);
    let csv = report::csv(&runs);
    match platform::save_report(&format!("atom-bench-{stamp}"), &md, &csv) {
        Some(path) => println!("Отчёт сохранён: {}\nПришли этот файл — по нему сравним честно.", path.display()),
        None => println!("Не удалось сохранить отчёт. Скопируй таблицу выше."),
    }
    platform::pause();
}

fn flush() {
    use std::io::Write;
    let _ = std::io::stdout().flush();
}

#[cfg(windows)]
mod platform {
    use super::{Browser, Kind, Phase, Timing};
    use std::{
        collections::{HashMap, HashSet},
        os::windows::process::CommandExt,
        path::{Path, PathBuf},
        process::Command,
        time::{Duration, Instant},
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, FILETIME, HWND, LPARAM},
        System::{
            Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS},
            ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX2},
            SystemInformation::{GetSystemInfo, GlobalMemoryStatusEx, MEMORYSTATUSEX, SYSTEM_INFO},
            Threading::{GetProcessTimes, OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE},
        },
        UI::WindowsAndMessaging::{
            EnumWindows, GetWindow, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, ShowWindow, GW_OWNER, SW_MINIMIZE, WM_CLOSE,
        },
    };

    fn env_path(var: &str) -> Option<PathBuf> {
        std::env::var_os(var).map(PathBuf::from)
    }

    fn first_existing(candidates: Vec<Option<PathBuf>>) -> Option<PathBuf> {
        candidates.into_iter().flatten().find(|p| p.is_file())
    }

    pub fn find_browsers() -> Vec<Browser> {
        let here = std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf));
        let portable = here.as_ref().and_then(|dir| {
            std::fs::read_dir(dir).ok()?.filter_map(|e| e.ok().map(|e| e.path())).find(|p| {
                let n = p.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
                n.starts_with("atom-portable") && n.ends_with(".exe")
            })
        });
        let atom = first_existing(vec![
            env_path("ATOM_EXE"),
            here.as_ref().map(|d| d.join("atom.exe")),
            portable,
            env_path("LOCALAPPDATA").map(|d| d.join("Programs").join("Atom").join("atom.exe")),
            env_path("ProgramFiles").map(|d| d.join("Atom").join("atom.exe")),
        ]);
        let chromium = |sub: &[&str]| {
            let tail: PathBuf = sub.iter().collect();
            first_existing(vec![
                env_path("ProgramFiles").map(|d| d.join(&tail)),
                env_path("ProgramFiles(x86)").map(|d| d.join(&tail)),
                env_path("LOCALAPPDATA").map(|d| d.join(&tail)),
            ])
        };
        let mut out = Vec::new();
        if let Some(exe) = atom {
            out.push(Browser { name: "Atom".into(), exe: exe.clone(), kind: Kind::Atom { shared_processes: false, efficiency: true } });
            // Для разбора: Atom без режима эффективности (ATOM_BENCH_NOECO=1).
            if std::env::var_os("ATOM_BENCH_NOECO").is_some() {
                out.push(Browser {
                    name: "Atom (без эконом. Windows)".into(),
                    exe: exe.clone(),
                    kind: Kind::Atom { shared_processes: false, efficiency: false },
                });
            }
            out.push(Browser { name: "Atom (общие процессы)".into(), exe, kind: Kind::Atom { shared_processes: true, efficiency: true } });
        }
        if let Some(exe) = chromium(&["Google", "Chrome", "Application", "chrome.exe"]) {
            out.push(Browser { name: "Chrome".into(), exe, kind: Kind::Chromium });
        }
        if let Some(exe) = chromium(&["BraveSoftware", "Brave-Browser", "Application", "brave.exe"]) {
            out.push(Browser { name: "Brave".into(), exe, kind: Kind::Chromium });
        }
        out
    }

    /// Чистый профиль для прогона. Atom получает свои списки фильтров (если они уже
    /// скачаны), чтобы не качать их посреди замера — как у Brave со своими списками.
    fn prepare_profile(b: &Browser) -> Result<PathBuf, String> {
        let dir = std::env::temp_dir().join("atom-bench").join(format!("{}-{}", b.name.replace(' ', "_").replace(['(', ')'], ""), std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        if let Kind::Atom { shared_processes, efficiency } = b.kind {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let mut filters_updated = 0;
            if let Some(src) = env_path("LOCALAPPDATA").map(|d| d.join("Atom").join("filters")) {
                if let Ok(entries) = std::fs::read_dir(&src) {
                    let dst = dir.join("filters");
                    let _ = std::fs::create_dir_all(&dst);
                    for e in entries.flatten() {
                        if std::fs::copy(e.path(), dst.join(e.file_name())).is_ok() {
                            filters_updated = now;
                        }
                    }
                }
            }
            let settings = format!(
                "{{\"search_engine\":\"google\",\"startup\":\"new\",\"auto_update\":false,\"shared_processes\":{shared_processes},\"efficiency\":{efficiency},\"filters_updated\":{filters_updated}}}"
            );
            std::fs::write(dir.join("settings.json"), settings).map_err(|e| e.to_string())?;
        }
        Ok(dir)
    }

    fn launch(b: &Browser, urls: &[&str], profile: &Path) -> Result<u32, String> {
        let mut cmd = Command::new(&b.exe);
        match b.kind {
            Kind::Atom { .. } => {
                cmd.env("ATOM_DATA_DIR", profile);
            }
            Kind::Chromium => {
                cmd.arg(format!("--user-data-dir={}", profile.display())).args(["--no-first-run", "--no-default-browser-check", "--new-window"]);
            }
        }
        cmd.args(urls);
        cmd.creation_flags(0x0000_0200); // CREATE_NEW_PROCESS_GROUP
        cmd.spawn().map(|c| c.id()).map_err(|e| e.to_string())
    }

    /// Все процессы, чьи предки — `root`.
    fn tree(root: u32) -> Vec<u32> {
        tree_named(root).into_iter().map(|(pid, _)| pid).collect()
    }

    /// Процессы дерева с именами exe.
    fn tree_named(root: u32) -> Vec<(u32, String)> {
        let mut parent: Vec<(u32, u32)> = Vec::new();
        let mut names: HashMap<u32, String> = HashMap::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap.is_null() || snap as isize == -1 {
                return vec![(root, String::new())];
            }
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut e) != 0 {
                loop {
                    parent.push((e.th32ProcessID, e.th32ParentProcessID));
                    let len = e.szExeFile.iter().position(|c| *c == 0).unwrap_or(e.szExeFile.len());
                    names.insert(e.th32ProcessID, String::from_utf16_lossy(&e.szExeFile[..len]));
                    if Process32NextW(snap, &mut e) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
        let mut set: HashSet<u32> = HashSet::new();
        if parent.iter().any(|(p, _)| *p == root) {
            set.insert(root);
        }
        loop {
            let before = set.len();
            for (pid, pp) in &parent {
                if set.contains(pp) && *pid != *pp {
                    set.insert(*pid);
                }
            }
            if set.len() == before {
                break;
            }
        }
        set.into_iter().map(|pid| (pid, names.get(&pid).cloned().unwrap_or_default())).collect()
    }

    /// Память (частный рабочий набор) и процессорное время процесса (в 100-нс тиках).
    fn measure(pid: u32) -> Option<(u64, u64)> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut c: PROCESS_MEMORY_COUNTERS_EX2 = std::mem::zeroed();
            c.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32;
            let mem = if K32GetProcessMemoryInfo(h, &mut c as *mut _ as *mut PROCESS_MEMORY_COUNTERS, c.cb) != 0 { c.PrivateWorkingSetSize as u64 } else { 0 };
            let (mut a, mut b, mut k, mut u): (FILETIME, FILETIME, FILETIME, FILETIME) = std::mem::zeroed();
            let cpu = if GetProcessTimes(h, &mut a, &mut b, &mut k, &mut u) != 0 {
                let t = |f: FILETIME| ((f.dwHighDateTime as u64) << 32) | f.dwLowDateTime as u64;
                t(k) + t(u)
            } else {
                0
            };
            CloseHandle(h);
            Some((mem, cpu))
        }
    }

    fn cores() -> u32 {
        unsafe {
            let mut si: SYSTEM_INFO = std::mem::zeroed();
            GetSystemInfo(&mut si);
            si.dwNumberOfProcessors.max(1)
        }
    }

    /// Меряет фазу: каждую секунду память дерева, в конце — средняя память за последние
    /// 5 секунд и средняя загрузка процессора за всю фазу (в % от всего процессора).
    fn phase(root: u32, length: Duration) -> (Phase, usize) {
        let start = Instant::now();
        let mut cpu_first: HashMap<u32, u64> = HashMap::new();
        let mut cpu_last: HashMap<u32, u64> = HashMap::new();
        let mut first_pass = true;
        let mut memory: Vec<u64> = Vec::new();
        let mut processes = 0;
        let mut names: HashMap<u32, String> = HashMap::new();
        while start.elapsed() < length {
            let pids = tree_named(root);
            processes = processes.max(pids.len());
            let mut total = 0u64;
            for (pid, name) in pids {
                names.insert(pid, name);
                if let Some((mem, cpu)) = measure(pid) {
                    total += mem;
                    // Процесс, появившийся посреди фазы, считаем с нуля: всё его время — в фазе.
                    cpu_first.entry(pid).or_insert(if first_pass { cpu } else { 0 });
                    cpu_last.insert(pid, cpu);
                }
            }
            first_pass = false;
            memory.push(total);
            std::thread::sleep(Duration::from_secs(1));
        }
        let wall = start.elapsed().as_secs_f64();
        let used: u64 = cpu_last.iter().map(|(pid, last)| last.saturating_sub(*cpu_first.get(pid).unwrap_or(&0))).sum();
        let to_percent = |ticks: u64| ticks as f64 / 1e7 / wall / cores() as f64 * 100.0;
        let cpu_percent = to_percent(used);
        // Кто больше всех тратил процессор — для разбора неожиданных цифр.
        let mut by_name: HashMap<String, u64> = HashMap::new();
        for (pid, last) in &cpu_last {
            let n = names.get(pid).cloned().unwrap_or_default();
            *by_name.entry(n).or_default() += last.saturating_sub(*cpu_first.get(pid).unwrap_or(&0));
        }
        let mut top: Vec<(String, u64)> = by_name.into_iter().filter(|(_, t)| *t > 0).collect();
        top.sort_by(|a, b| b.1.cmp(&a.1));
        let top = top.iter().take(3).map(|(n, t)| format!("{n} {:.1}%", to_percent(*t))).collect::<Vec<_>>().join(", ");
        let tail = &memory[memory.len().saturating_sub(5)..];
        let memory = if tail.is_empty() { 0 } else { tail.iter().sum::<u64>() / tail.len() as u64 };
        (Phase { memory, cpu_percent, top }, processes)
    }

    /// Окна верхнего уровня, принадлежащие процессам дерева.
    fn windows_of(pids: &[u32]) -> Vec<HWND> {
        struct Ctx<'a> {
            pids: &'a [u32],
            out: Vec<HWND>,
        }
        unsafe extern "system" fn each(hwnd: HWND, lparam: LPARAM) -> i32 {
            let ctx = &mut *(lparam as *mut Ctx);
            let mut pid = 0u32;
            GetWindowThreadProcessId(hwnd, &mut pid);
            if ctx.pids.contains(&pid) && IsWindowVisible(hwnd) != 0 && GetWindow(hwnd, GW_OWNER).is_null() {
                ctx.out.push(hwnd);
            }
            1
        }
        let mut ctx = Ctx { pids, out: Vec::new() };
        unsafe {
            EnumWindows(Some(each), &mut ctx as *mut Ctx as LPARAM);
        }
        ctx.out
    }

    fn close(root: u32) {
        let pids = tree(root);
        for w in windows_of(&pids) {
            unsafe {
                PostMessageW(w, WM_CLOSE, 0, 0);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline && !tree(root).is_empty() {
            std::thread::sleep(Duration::from_millis(500));
        }
        for pid in tree(root).into_iter().chain(pids) {
            unsafe {
                let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if !h.is_null() {
                    TerminateProcess(h, 0);
                    CloseHandle(h);
                }
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    }

    pub fn run_once(b: &Browser, urls: &[&str], t: Timing) -> Result<(Phase, Phase, usize), String> {
        let profile = prepare_profile(b)?;
        let root = launch(b, urls, &profile)?;
        std::thread::sleep(t.load);
        if tree(root).is_empty() {
            let _ = std::fs::remove_dir_all(&profile);
            return Err("браузер закрылся сам (возможно, уже был открыт с этим профилем)".into());
        }
        let (front, n1) = phase(root, t.front);
        for w in windows_of(&tree(root)) {
            unsafe {
                ShowWindow(w, SW_MINIMIZE);
            }
        }
        let (back, n2) = phase(root, t.back);
        close(root);
        let _ = std::fs::remove_dir_all(&profile);
        Ok((front, back, n1.max(n2)))
    }

    pub fn system_info() -> String {
        unsafe {
            let mut m: MEMORYSTATUSEX = std::mem::zeroed();
            m.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
            GlobalMemoryStatusEx(&mut m);
            format!("{} логических ядер, {:.1} ГБ памяти", cores(), m.ullTotalPhys as f64 / 1024.0 / 1024.0 / 1024.0)
        }
    }

    pub fn timestamp() -> String {
        // Без лишних библиотек: секунды Unix → дата-время UTC.
        let s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        super::report::utc_stamp(s)
    }

    pub fn save_report(name: &str, md: &str, csv: &str) -> Option<PathBuf> {
        let dirs = [
            std::env::current_exe().ok().and_then(|p| p.parent().map(Path::to_path_buf)),
            env_path("USERPROFILE").map(|d| d.join("Desktop")),
            std::env::current_dir().ok(),
        ];
        for dir in dirs.into_iter().flatten() {
            let md_path = dir.join(format!("{name}.md"));
            // BOM — чтобы Блокнот и Excel точно поняли кириллицу.
            if std::fs::write(&md_path, format!("\u{feff}{md}")).is_ok() {
                let _ = std::fs::write(dir.join(format!("{name}.csv")), format!("\u{feff}{csv}"));
                return Some(md_path);
            }
        }
        None
    }

    pub fn pause() {
        println!("\nНажми Enter, чтобы закрыть.");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
}

#[cfg(not(windows))]
mod platform {
    use super::{Browser, Phase, Timing};
    use std::path::PathBuf;
    pub fn find_browsers() -> Vec<Browser> {
        Vec::new()
    }
    pub fn run_once(_: &Browser, _: &[&str], _: Timing) -> Result<(Phase, Phase, usize), String> {
        Err("замеры работают только в Windows".into())
    }
    pub fn system_info() -> String {
        String::new()
    }
    pub fn timestamp() -> String {
        super::report::utc_stamp(0)
    }
    pub fn save_report(_: &str, _: &str, _: &str) -> Option<PathBuf> {
        None
    }
    pub fn pause() {}
}
