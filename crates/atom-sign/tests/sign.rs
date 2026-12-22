//! Сквозная проверка: подпись через переменные окружения, как в GitHub Actions.

use std::process::Command;

fn run(args: &[&str], key: Option<(&str, &str)>) -> (bool, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_atom-sign"));
    cmd.args(args).env_remove("ATOM_SIGN_KEY").env_remove("ATOM_SIGN_PASSWORD");
    if let Some((k, p)) = key {
        cmd.env("ATOM_SIGN_KEY", k).env("ATOM_SIGN_PASSWORD", p);
    }
    let out = cmd.output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr))
}

#[test]
fn sign_then_verify() {
    let dir = std::env::temp_dir().join(format!("atom-sign-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("Atom-Setup-0.1.0-test.exe");
    std::fs::write(&file, b"installer").unwrap();
    let f = file.to_str().unwrap();

    let kp = minisign::KeyPair::generate_encrypted_keypair(Some("пароль".into())).unwrap();
    let sk = kp.sk.to_box(None).unwrap().into_string();
    let pk = kp.pk.to_base64();

    // без секрета — отказ, файл подписи не появляется
    let (ok, out) = run(&["sign", f], None);
    assert!(!ok && out.contains("ATOM_SIGN_KEY"), "{out}");
    assert!(!dir.join("Atom-Setup-0.1.0-test.exe.minisig").exists());
    // неверный пароль — отказ, секрет не печатается
    let (ok, out) = run(&["sign", f], Some((&sk, "не тот")));
    assert!(!ok && !out.contains(&sk), "{out}");
    // подпись и проверка
    let (ok, out) = run(&["sign", f], Some((&sk, "пароль")));
    assert!(ok, "{out}");
    let (ok, out) = run(&["verify", "--key", &pk, f], None);
    assert!(ok, "{out}");
    // подменённый файл не проходит
    std::fs::write(&file, b"evil").unwrap();
    let (ok, _) = run(&["verify", "--key", &pk, f], None);
    assert!(!ok);
    // ключ, вшитый в эту сборку, пока не задан — проверка им честно не проходит
    let (ok, out) = run(&["verify", f], None);
    assert!(!ok && out.contains("UPDATE_PUBLIC_KEY"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}
