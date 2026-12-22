//! Подпись установщиков Atom при выпуске.
//!
//! `atom-sign sign <файл>…` — подписать закрытым ключом из переменных окружения
//!   `ATOM_SIGN_KEY` (содержимое файла закрытого ключа minisign) и `ATOM_SIGN_PASSWORD`.
//!   Рядом появляется `<файл>.minisig`. Ключ и пароль никуда не выводятся.
//! `atom-sign verify <файл>…` — проверить подпись ключом, вшитым в эту сборку Atom
//!   (`atom_core::update::UPDATE_PUBLIC_KEY`): так CI убеждается, что подписано тем
//!   ключом, который будут проверять пользователи. `--key <base64>` — другой ключ (для тестов).
//!
//! Процедура выпуска и создания ключей — `docs/RELEASE-SIGNING.md`.

use atom_core::update::{signed_comment, verify_signature, UPDATE_PUBLIC_KEY};
use std::{env, fs, path::Path, process::ExitCode};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.split_first() {
        Some((cmd, files)) if cmd == "sign" && !files.is_empty() => sign(files),
        Some((cmd, rest)) if cmd == "verify" && rest.len() >= 3 && rest[0] == "--key" => verify(&rest[1], &rest[2..]),
        Some((cmd, files)) if cmd == "verify" && !files.is_empty() => verify(UPDATE_PUBLIC_KEY, files),
        _ => Err("использование: atom-sign sign|verify <файл>…".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("atom-sign: {e}");
            ExitCode::FAILURE
        }
    }
}

fn name_of(path: &str) -> Result<String, String> {
    Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned()).ok_or_else(|| format!("{path}: нет имени файла"))
}

fn sign(files: &[String]) -> Result<(), String> {
    let key = env::var("ATOM_SIGN_KEY").map_err(|_| "нет ATOM_SIGN_KEY: закрытый ключ не передан (секрет GitHub не задан)".to_string())?;
    if key.trim().is_empty() {
        return Err("ATOM_SIGN_KEY пустой: секрет GitHub не задан".into());
    }
    // Пароль передаём всегда: без него minisign стал бы спрашивать его в консоли и завис бы в CI.
    let password = env::var("ATOM_SIGN_PASSWORD").unwrap_or_default();
    let sk = minisign::SecretKeyBox::from_string(&key)
        .and_then(|b| b.into_secret_key(Some(password)))
        .map_err(|_| "закрытый ключ не читается или пароль неверный".to_string())?;
    for file in files {
        let name = name_of(file)?;
        let data = fs::File::open(file).map_err(|e| format!("{file}: {e}"))?;
        let sig = minisign::sign(None, &sk, data, Some(&signed_comment(&name)), Some("Atom update signature"))
            .map_err(|_| format!("{file}: не удалось подписать"))?;
        fs::write(format!("{file}.minisig"), sig.into_string()).map_err(|e| format!("{file}.minisig: {e}"))?;
        println!("подписан {name}");
    }
    Ok(())
}

fn verify(key: &str, files: &[String]) -> Result<(), String> {
    if key.trim().is_empty() {
        return Err("в atom-core не задан UPDATE_PUBLIC_KEY: пользователи не смогут проверить подпись".into());
    }
    for file in files {
        let name = name_of(file)?;
        let data = fs::read(file).map_err(|e| format!("{file}: {e}"))?;
        let sig = fs::read_to_string(format!("{file}.minisig")).map_err(|e| format!("{file}.minisig: {e}"))?;
        verify_signature(&data, &sig, &name, key).map_err(|e| format!("{name}: {e}"))?;
        println!("подпись верна: {name}");
    }
    Ok(())
}
