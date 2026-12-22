//! Автообновление: проверка, скачивание и запуск установщика.
//!
//! Работает в отдельном потоке один раз при запуске Atom и не чаще раза в сутки
//! (правило 3: никаких фоновых таймеров). Для запросов используется `curl.exe`,
//! встроенный в Windows 10/11, — без новых библиотек в Atom (правило 1).

use atom_core::update::{self, Update};
use std::{path::PathBuf, process::Command, time::Duration};

/// Версия этой сборки. Автосборка GitHub передаёт её при выпуске релиза.
pub const VERSION: &str = match option_env!("ATOM_VERSION") {
    Some(v) => v,
    None => "0.0.0-dev",
};

/// Через сколько после запуска проверять: не мешаем открытию первой страницы.
const START_DELAY: Duration = Duration::from_secs(8);

/// Итог проверки.
pub enum Found {
    /// Установщик скачан, контрольная сумма и подпись проверены — можно ставить.
    /// Подпись хранится, чтобы проверить файл ещё раз прямо перед запуском.
    Ready { version: String, installer: PathBuf, signature: String },
    /// Есть новая версия, но это portable-сборка: открыть страницу релиза.
    Available { version: String, page: String },
}

/// Запускает проверку в отдельном потоке. `on_done` получает время проверки
/// (если запрос к GitHub удался) и найденное обновление.
pub fn spawn_check(manual: bool, on_done: impl FnOnce(Option<u64>, Option<Found>) + Send + 'static) {
    std::thread::spawn(move || {
        if !manual {
            std::thread::sleep(START_DELAY);
        }
        match check() {
            Ok(found) => on_done(Some(now()), found),
            Err(_) => on_done(None, None), // нет интернета — попробуем при следующем запуске
        }
    });
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default()
}

fn check() -> Result<Option<Found>, String> {
    let json = curl(&["-H", "Accept: application/vnd.github+json", update::RELEASES_API])?;
    let json = String::from_utf8(json).map_err(|e| e.to_string())?;
    let Some(Update { version, page, installer, signature }) = update::pick_update(&json, VERSION) else {
        return Ok(None);
    };

    // Portable-сборка (без установщика рядом) и сборка без ключа подписи — только
    // сообщаем о новой версии: поставить её сами мы не можем или не можем проверить.
    let Some(asset) = installer.filter(|_| is_installed() && !update::UPDATE_PUBLIC_KEY.is_empty()) else {
        return Ok(Some(Found::Available { version, page }));
    };
    // Без подписи установщик не скачиваем и не ставим (аудит S2).
    let Some(sig_asset) = signature else {
        return Err("у обновления нет подписи".into());
    };
    let sig = curl(&[&sig_asset.browser_download_url])?;
    let sig = String::from_utf8(sig).map_err(|_| "испорченная подпись".to_string())?;
    if sig.len() > 4096 {
        return Err("испорченная подпись".into());
    }

    let path = std::env::temp_dir().join(&asset.name);
    let tmp = path.with_extension("download");
    curl(&["-o", &tmp.to_string_lossy(), &asset.browser_download_url])?;
    let data = std::fs::read(&tmp).map_err(|e| e.to_string())?;
    if !update::digest_matches(asset.digest.as_deref(), &data) {
        let _ = std::fs::remove_file(&tmp);
        return Err("контрольная сумма не совпала".into());
    }
    if let Err(e) = update::verify_signature(&data, &sig, &asset.name, update::UPDATE_PUBLIC_KEY) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    Ok(Some(Found::Ready { version, installer: path, signature: sig }))
}

/// Тихо ставит скачанное обновление. Установщик сам закроет Atom и запустит его снова.
/// Подпись проверяется ещё раз прямо перед запуском: файл во временной папке могли подменить.
pub fn install(installer: &PathBuf, signature: &str) -> std::io::Result<()> {
    let name = installer.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let data = std::fs::read(installer)?;
    update::verify_signature(&data, signature, &name, update::UPDATE_PUBLIC_KEY).map_err(std::io::Error::other)?;
    let mut args = vec!["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/CLOSEAPPLICATIONS", "/RELAUNCH=1"];
    if is_all_users() {
        args.push("/ALLUSERS"); // Atom стоит в Program Files — Windows спросит разрешение
    }
    Command::new(installer).args(args).spawn().map(|_| ())
}

/// Atom поставлен установщиком: рядом с exe лежит программа удаления Inno Setup.
fn is_installed() -> bool {
    std::env::current_exe().ok().and_then(|exe| exe.parent().map(|dir| dir.join("unins000.exe").exists())).unwrap_or(false)
}

/// Установлен для всех пользователей (в Program Files).
fn is_all_users() -> bool {
    let exe = std::env::current_exe().unwrap_or_default().to_string_lossy().to_lowercase();
    ["ProgramFiles", "ProgramW6432"].iter().filter_map(std::env::var_os).any(|dir| exe.starts_with(&dir.to_string_lossy().to_lowercase()))
}

/// Запрос через системный `curl.exe` (по полному пути — чтобы не подменили через PATH).
pub(crate) fn curl(args: &[&str]) -> Result<Vec<u8>, String> {
    let system = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| "C:\\Windows".into());
    let mut cmd = Command::new(system.join("System32").join("curl.exe"));
    cmd.args(["-fsSL", "--max-time", "300", "-H", &format!("User-Agent: Atom/{VERSION}")]).args(args);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: без мелькающей консоли
    }
    let out = cmd.output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}
