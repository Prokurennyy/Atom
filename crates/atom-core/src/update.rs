//! Автообновление: сравнение версий и выбор релиза на GitHub.
//! Скачиванием и установкой занимается сам Atom (`crates/atom/src/updater.rs`).

use minisign_verify::{PublicKey, Signature};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;

/// Список релизов. `per_page=10` хватает: нам нужен только самый свежий.
pub const RELEASES_API: &str = "https://api.github.com/repos/Prokurennyy/Atom/releases?per_page=10";
/// Скачиваем только отсюда — из релизов нашего репозитория.
pub const DOWNLOAD_PREFIX: &str = "https://github.com/Prokurennyy/Atom/releases/download/";
/// Открытый ключ подписи обновлений: строка base64 из файла `atom.pub` (minisign, Ed25519).
/// Закрытый ключ есть только у владельца проекта и в секретах GitHub Actions, в репозитории его нет.
/// Пустая строка — ключ ещё не задан: такая сборка не ставит обновления сама (только сообщает о них).
pub const UPDATE_PUBLIC_KEY: &str = "";

/// Доверенный комментарий подписи. Он подписан вместе с файлом, поэтому подпись
/// одного установщика нельзя выдать за подпись другого (например, старой версии).
pub fn signed_comment(asset_name: &str) -> String {
    format!("atom-update file:{asset_name}")
}

/// Проверяет подпись установщика до его запуска. `Err` — ставить нельзя.
pub fn verify_signature(data: &[u8], signature: &str, asset_name: &str, public_key: &str) -> Result<(), String> {
    let public_key = public_key.trim();
    if public_key.is_empty() {
        return Err("в этой сборке нет ключа подписи".into());
    }
    let key = PublicKey::from_base64(public_key).map_err(|_| "испорченный открытый ключ".to_string())?;
    let sig = Signature::decode(signature).map_err(|_| "испорченная подпись".to_string())?;
    key.verify(data, &sig, false).map_err(|_| "подпись не совпала".to_string())?;
    if sig.trusted_comment() != signed_comment(asset_name) {
        return Err("подпись от другого файла".into());
    }
    Ok(())
}

/// Проверяем не чаще раза в сутки.
pub const CHECK_INTERVAL_SECS: u64 = 24 * 60 * 60;

/// Версия вида `0.1.0`, `0.1.0-alpha.3`, `v1.2.0` (правила SemVer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    core: [u64; 3],
    pre: Vec<Ident>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Ident {
    Num(u64),
    Text(String),
}

impl Version {
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim().trim_start_matches(['v', 'V']);
        let text = text.split('+').next()?; // метаданные сборки не влияют на порядок
        let (core, pre) = match text.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (text, None),
        };
        let mut nums = core.split('.').map(|p| p.parse::<u64>().ok());
        let parsed = [nums.next()??, nums.next()??, nums.next()??];
        if nums.next().is_some() {
            return None;
        }
        let pre = match pre {
            None => Vec::new(),
            Some(p) if p.is_empty() => return None,
            Some(p) => p
                .split('.')
                .map(|id| match id.parse::<u64>() {
                    Ok(n) => Some(Ident::Num(n)),
                    Err(_) if !id.is_empty() => Some(Ident::Text(id.to_string())),
                    Err(_) => None,
                })
                .collect::<Option<Vec<_>>>()?,
        };
        Some(Version { core: parsed, pre })
    }

    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
}

impl Ord for Ident {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Ident::Num(a), Ident::Num(b)) => a.cmp(b),
            (Ident::Num(_), Ident::Text(_)) => Ordering::Less,
            (Ident::Text(_), Ident::Num(_)) => Ordering::Greater,
            (Ident::Text(a), Ident::Text(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for Ident {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.core.cmp(&other.core).then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => Ordering::Equal,
            (true, false) => Ordering::Greater, // 1.0.0 новее 1.0.0-alpha
            (false, true) => Ordering::Less,
            (false, false) => self.pre.cmp(&other.pre),
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Asset {
    pub name: String,
    pub browser_download_url: String,
    /// `sha256:…` — GitHub считает сам при загрузке файла в релиз.
    #[serde(default)]
    pub digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    assets: Vec<Asset>,
}

/// Найденное обновление.
#[derive(Debug, Clone)]
pub struct Update {
    pub version: String,
    /// Страница релиза — для portable-версии, которая не умеет ставить себя сама.
    pub page: String,
    /// Установщик `Atom-Setup-….exe`.
    pub installer: Option<Asset>,
    /// Его подпись `Atom-Setup-….exe.minisig`. Без неё установщик не ставится.
    pub signature: Option<Asset>,
}

/// Выбирает самый новый релиз, который новее `current`.
/// Пока Atom в альфе, ему предлагаются и альфы; стабильной версии — только стабильные.
pub fn pick_update(releases_json: &str, current: &str) -> Option<Update> {
    let current = Version::parse(current)?;
    let releases: Vec<Release> = serde_json::from_str(releases_json).ok()?;
    releases
        .into_iter()
        .filter(|r| !r.draft)
        .filter_map(|r| Version::parse(&r.tag_name).map(|v| (v, r)))
        .filter(|(v, _)| *v > current && (current.is_prerelease() || !v.is_prerelease()))
        .max_by(|(a, _), (b, _)| a.cmp(b))
        .map(|(_, r)| {
            let ours = |a: &&Asset| a.browser_download_url.starts_with(DOWNLOAD_PREFIX);
            let installer = r.assets.iter().find(|a| a.name.starts_with("Atom-Setup-") && a.name.ends_with(".exe")).filter(ours).cloned();
            let signature = installer.as_ref().and_then(|i| r.assets.iter().find(|a| a.name == format!("{}.minisig", i.name)).filter(ours).cloned());
            Update { version: r.tag_name.trim_start_matches(['v', 'V']).to_string(), page: r.html_url, installer, signature }
        })
}

/// Совпадает ли файл с контрольной суммой из релиза. Нет суммы — проверять нечем,
/// тогда полагаемся на HTTPS и адрес нашего репозитория.
pub fn digest_matches(digest: Option<&str>, data: &[u8]) -> bool {
    match digest.and_then(|d| d.strip_prefix("sha256:")) {
        None => digest.is_none(),
        Some(expected) => sha256_hex(data).eq_ignore_ascii_case(expected.trim()),
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect()
}

/// Пора ли проверять: прошли сутки с прошлой проверки.
pub fn is_due(last_check: u64, now: u64) -> bool {
    now.saturating_sub(last_check) >= CHECK_INTERVAL_SECS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap()
    }

    #[test]
    fn semver_order() {
        let order = [
            "0.1.0-alpha.2",
            "0.1.0-alpha.3",
            "0.1.0-alpha.10",
            "0.1.0-alpha.12",
            "0.1.0-alpha.12.1",
            "0.1.0-alpha.13",
            "0.1.0-beta.1",
            "0.1.0-rc.1",
            "0.1.0",
            "0.1.1",
            "0.2.0",
            "1.0.0",
        ];
        for pair in order.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
        assert_eq!(v("v0.1.0-alpha.3"), v("0.1.0-alpha.3"));
        assert_eq!(v("1.0.0+build.5"), v("1.0.0"));
    }

    #[test]
    fn bad_versions() {
        for s in ["", "main", "1.0", "1.0.0.0", "1.0.0-", "1.0.0-a..b", "x.y.z"] {
            assert!(Version::parse(s).is_none(), "{s}");
        }
    }

    const JSON: &str = r#"[
      {"tag_name":"v0.2.0-alpha.1","draft":true,"html_url":"d","assets":[]},
      {"tag_name":"v0.1.0-alpha.4","draft":false,"html_url":"https://github.com/Prokurennyy/Atom/releases/tag/v0.1.0-alpha.4",
       "assets":[
         {"name":"Atom-portable-windows-x64.exe","browser_download_url":"https://github.com/Prokurennyy/Atom/releases/download/v0.1.0-alpha.4/Atom-portable-windows-x64.exe"},
         {"name":"Atom-Setup-0.1.0-alpha.4.exe","browser_download_url":"https://github.com/Prokurennyy/Atom/releases/download/v0.1.0-alpha.4/Atom-Setup-0.1.0-alpha.4.exe","digest":"sha256:abc"}
       ]},
      {"tag_name":"v0.1.0-alpha.3","draft":false,"html_url":"p3","assets":[]}
    ]"#;

    #[test]
    fn picks_newest_non_draft() {
        let u = pick_update(JSON, "0.1.0-alpha.3").unwrap();
        assert_eq!(u.version, "0.1.0-alpha.4");
        let inst = u.installer.unwrap();
        assert_eq!(inst.name, "Atom-Setup-0.1.0-alpha.4.exe");
        assert_eq!(inst.digest.as_deref(), Some("sha256:abc"));
    }

    #[test]
    fn nothing_when_up_to_date_or_dev() {
        assert!(pick_update(JSON, "0.1.0-alpha.4").is_none());
        assert!(pick_update(JSON, "0.1.0").is_none()); // стабильной не предлагаем альфу
        assert!(pick_update(JSON, "0.0.0-dev").is_some());
        assert!(pick_update("not json", "0.1.0-alpha.1").is_none());
    }

    #[test]
    fn foreign_download_links_are_ignored() {
        let json = r#"[{"tag_name":"v9.0.0","html_url":"x","assets":[
          {"name":"Atom-Setup-9.0.0.exe","browser_download_url":"https://evil.example/Atom-Setup-9.0.0.exe"}]}]"#;
        let u = pick_update(json, "1.0.0").unwrap();
        assert!(u.installer.is_none());
    }

    #[test]
    fn digests() {
        let data = b"atom";
        let hex = sha256_hex(data);
        assert!(digest_matches(Some(&format!("sha256:{hex}")), data));
        assert!(digest_matches(Some(&format!("sha256:{}", hex.to_uppercase())), data));
        assert!(!digest_matches(Some("sha256:00"), data));
        assert!(!digest_matches(Some("md5:00"), data)); // неизвестный формат — не доверяем
        assert!(digest_matches(None, data));
    }

    #[test]
    fn once_a_day() {
        assert!(is_due(0, 1_700_000_000));
        assert!(!is_due(1_700_000_000, 1_700_000_000 + 3600));
        assert!(is_due(1_700_000_000, 1_700_000_000 + CHECK_INTERVAL_SECS));
    }

    fn keypair() -> (minisign::KeyPair, String) {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let b64 = kp.pk.to_base64();
        (kp, b64)
    }

    fn sign(kp: &minisign::KeyPair, data: &[u8], comment: &str) -> String {
        minisign::sign(Some(&kp.pk), &kp.sk, std::io::Cursor::new(data), Some(comment), None).unwrap().into_string()
    }

    #[test]
    fn signature_accepts_only_the_right_file_and_key() {
        let (kp, pk) = keypair();
        let data = b"installer bytes";
        let name = "Atom-Setup-0.1.0-alpha.13.exe";
        let sig = sign(&kp, data, &signed_comment(name));
        assert_eq!(verify_signature(data, &sig, name, &pk), Ok(()));
        // подменённый файл
        assert!(verify_signature(b"evil bytes", &sig, name, &pk).is_err());
        // подпись старого установщика под новым именем
        assert_eq!(verify_signature(data, &sig, "Atom-Setup-0.1.0-alpha.14.exe", &pk), Err("подпись от другого файла".into()));
        // чужой ключ
        let (other, _) = keypair();
        assert!(verify_signature(data, &sign(&other, data, &signed_comment(name)), name, &pk).is_err());
        // ключ не задан, мусор вместо подписи
        assert!(verify_signature(data, &sig, name, "").is_err());
        assert!(verify_signature(data, "мусор", name, &pk).is_err());
        // подделанный доверенный комментарий
        let forged = sig.replace("atom-update file:", "atom-update file:x");
        assert!(verify_signature(data, &forged, name, &pk).is_err());
    }

    #[test]
    fn picks_signature_asset() {
        let json = r#"[{"tag_name":"v0.1.0-alpha.13","draft":false,"html_url":"https://github.com/Prokurennyy/Atom/releases/tag/v0.1.0-alpha.13","assets":[
          {"name":"Atom-Setup-0.1.0-alpha.13.exe","browser_download_url":"https://github.com/Prokurennyy/Atom/releases/download/v0.1.0-alpha.13/Atom-Setup-0.1.0-alpha.13.exe"},
          {"name":"Atom-Setup-0.1.0-alpha.13.exe.minisig","browser_download_url":"https://github.com/Prokurennyy/Atom/releases/download/v0.1.0-alpha.13/Atom-Setup-0.1.0-alpha.13.exe.minisig"}]},
          {"tag_name":"v0.1.0-alpha.12","assets":[{"name":"Atom-Setup-0.1.0-alpha.12.exe","browser_download_url":"https://github.com/Prokurennyy/Atom/releases/download/v0.1.0-alpha.12/Atom-Setup-0.1.0-alpha.12.exe"}]}]"#;
        let u = pick_update(json, "0.1.0-alpha.12").unwrap();
        assert_eq!(u.signature.unwrap().name, "Atom-Setup-0.1.0-alpha.13.exe.minisig");
        let json = json
            .replace("download/v0.1.0-alpha.13/Atom-Setup-0.1.0-alpha.13.exe.minisig", "../../evil/x.minisig")
            .replace("https://github.com/Prokurennyy/Atom/releases/../../evil", "https://evil.example");
        let u = pick_update(&json, "0.1.0-alpha.12").unwrap();
        assert!(u.installer.is_some());
        assert!(u.signature.is_none(), "подпись с чужого адреса не берём");
    }
}
