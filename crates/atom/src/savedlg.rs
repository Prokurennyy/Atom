//! Окно Windows «Сохранить как» для загрузок (настройка «Спрашивать, куда сохранять»).

use std::path::{Path, PathBuf};

/// Спросить место для файла. `suggested` — папка и имя, которые предлагает Atom.
/// `None` — человек закрыл окно: файл не сохраняется.
#[cfg(windows)]
pub fn ask(owner: isize, suggested: &Path, all_files: &str) -> Option<PathBuf> {
    use windows::{
        core::{HSTRING, PCWSTR},
        Win32::{
            Foundation::HWND,
            System::Com::{CoCreateInstance, CoTaskMemFree, CLSCTX_INPROC_SERVER},
            UI::Shell::{
                Common::COMDLG_FILTERSPEC, FileSaveDialog, IFileSaveDialog, IShellItem, SHCreateItemFromParsingName, FOS_FORCEFILESYSTEM,
                FOS_OVERWRITEPROMPT, SIGDN_FILESYSPATH,
            },
        },
    };
    unsafe {
        let dlg: IFileSaveDialog = CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER).ok()?;
        let name = suggested.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let _ = dlg.SetFileName(&HSTRING::from(name.as_str()));
        if let Some(dir) = suggested.parent().filter(|d| d.is_dir()) {
            if let Ok(item) = SHCreateItemFromParsingName::<_, _, IShellItem>(&HSTRING::from(dir.as_os_str()), None) {
                let _ = dlg.SetFolder(&item);
            }
        }
        // Тип файла как у оригинала, чтобы Windows не дописала чужое расширение.
        let ext = suggested.extension().map(|e| e.to_string_lossy().into_owned()).filter(|e| !e.is_empty());
        let (label, spec) = match &ext {
            Some(e) => (HSTRING::from(format!("{} (*.{e})", e.to_uppercase())), HSTRING::from(format!("*.{e}"))),
            None => (HSTRING::from(all_files), HSTRING::from("*.*")),
        };
        let (all_label, all_spec) = (HSTRING::from(all_files), HSTRING::from("*.*"));
        let filters = [
            COMDLG_FILTERSPEC { pszName: PCWSTR(label.as_ptr()), pszSpec: PCWSTR(spec.as_ptr()) },
            COMDLG_FILTERSPEC { pszName: PCWSTR(all_label.as_ptr()), pszSpec: PCWSTR(all_spec.as_ptr()) },
        ];
        let _ = dlg.SetFileTypes(if ext.is_some() { &filters[..] } else { &filters[1..] });
        if let Some(e) = &ext {
            let _ = dlg.SetDefaultExtension(&HSTRING::from(e.as_str()));
        }
        if let Ok(opts) = dlg.GetOptions() {
            let _ = dlg.SetOptions(opts | FOS_OVERWRITEPROMPT | FOS_FORCEFILESYSTEM);
        }
        dlg.Show(Some(HWND(owner as _))).ok()?; // «Отмена» — ошибка ERROR_CANCELLED
        let item = dlg.GetResult().ok()?;
        let p = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        let path = p.to_string().ok().map(PathBuf::from);
        CoTaskMemFree(Some(p.0 as _));
        path
    }
}

#[cfg(not(windows))]
pub fn ask(_: isize, suggested: &Path, _: &str) -> Option<PathBuf> {
    Some(suggested.to_path_buf())
}
