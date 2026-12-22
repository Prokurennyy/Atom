//! Правила загрузок: какие файлы — программы и скрипты (для них Atom спрашивает
//! подтверждение), и откуда загрузка (для подписи в окне).

/// Расширения, которые запускают код: программы, установщики, скрипты, ярлыки,
/// образы дисков (Windows открывает их одним щелчком и запускает содержимое).
const PROGRAMS: &[&str] = &[
    "exe",
    "msi",
    "msix",
    "msixbundle",
    "appx",
    "appxbundle",
    "appinstaller",
    "msp",
    "mst",
    "com",
    "scr",
    "pif",
    "cpl",
    "bat",
    "cmd",
    "ps1",
    "psm1",
    "psd1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "wsc",
    "hta",
    "lnk",
    "url",
    "reg",
    "inf",
    "jar",
    "dll",
    "sys",
    "application",
    "gadget",
    "msc",
    "iso",
    "img",
    "vhd",
    "vhdx",
    "chm",
    "settingcontent-ms",
    "library-ms",
    "search-ms",
];

/// Файл — программа или скрипт: решает последнее расширение (`счёт.pdf.exe` — программа).
pub fn is_program(name: &str) -> bool {
    let name = name.trim_end_matches(['.', ' ']); // Windows отбрасывает точки и пробелы в конце
    match name.rsplit_once('.') {
        Some((_, ext)) => PROGRAMS.iter().any(|p| p.eq_ignore_ascii_case(ext)),
        None => false,
    }
}

/// Хост адреса для подписи «с сайта …»: `https://www.site.com/a` → `site.com`.
pub fn host(url: &str) -> Option<String> {
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://"))?;
    let host = rest.split(['/', '?', '#']).next()?.rsplit('@').next()?;
    let host = host.split(':').next()?.trim_start_matches("www.");
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs() {
        for n in ["setup.exe", "SETUP.EXE", "a.msi", "run.bat", "x.ps1", "invoice.pdf.exe", "evil.exe.", "evil.exe ", "d.iso", "l.lnk", "s.js"] {
            assert!(is_program(n), "{n}");
        }
        for n in ["a.zip", "photo.jpg", "doc.pdf", "exe", "notes.txt", "song.mp3", "archive.7z", ""] {
            assert!(!is_program(n), "{n}");
        }
    }

    #[test]
    fn hosts() {
        assert_eq!(host("https://www.Kichkas.biz/progi/1.html").as_deref(), Some("kichkas.biz"));
        assert_eq!(host("http://127.0.0.1:8123/file.bin").as_deref(), Some("127.0.0.1"));
        assert_eq!(host("http://user@site.com/x").as_deref(), Some("site.com"));
        assert_eq!(host("blob:https://a.com/1"), None);
        assert_eq!(host("data:text/plain,x"), None);
    }
}
