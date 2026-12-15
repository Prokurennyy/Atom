//! Вшивает иконку и описание в atom.exe (только при сборке под Windows).

fn main() {
    println!("cargo:rerun-if-changed=assets/atom.ico");
    println!("cargo:rerun-if-env-changed=ATOM_VERSION");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    // Ресурс №1 — его же окно берёт как свою иконку (см. main.rs).
    res.set_icon_with_id("assets/atom.ico", "1");
    res.set("ProductName", "Atom");
    res.set("FileDescription", "Atom");
    res.compile().expect("не удалось вшить иконку");
}
