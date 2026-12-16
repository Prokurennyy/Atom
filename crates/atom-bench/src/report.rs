//! Итоги замеров: медианы, таблица в консоли, Markdown и CSV.

/// Одна фаза замера.
#[derive(Debug, Clone, Default)]
pub struct Phase {
    /// Память всего дерева процессов, байты (среднее за последние 5 секунд фазы).
    pub memory: u64,
    /// Средняя загрузка процессора за фазу, % от всего процессора.
    pub cpu_percent: f64,
    /// Три процесса, которые тратили больше всего процессора (имя и %).
    pub top: String,
}

#[derive(Debug, Clone)]
pub struct Run {
    pub browser: String,
    pub scenario: String,
    pub front: Phase,
    pub back: Phase,
    pub processes: usize,
}

/// Медиана по прогонам для пары «браузер — сценарий».
#[derive(Debug, Clone)]
pub struct Row {
    pub browser: String,
    pub scenario: String,
    pub front: Phase,
    pub back: Phase,
    pub processes: usize,
    /// Сколько прогонов вошло в медиану.
    #[allow(dead_code)]
    pub rounds: usize,
}

pub fn mb(bytes: u64) -> u64 {
    (bytes + 512 * 1024) / (1024 * 1024)
}

fn median_u64(mut v: Vec<u64>) -> u64 {
    v.sort_unstable();
    if v.is_empty() {
        0
    } else {
        v[v.len() / 2]
    }
}

fn median_f64(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    if v.is_empty() {
        0.0
    } else {
        v[v.len() / 2]
    }
}

pub fn summarize(runs: &[Run]) -> Vec<Row> {
    let mut keys: Vec<(String, String)> = Vec::new();
    for r in runs {
        let k = (r.scenario.clone(), r.browser.clone());
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    keys.into_iter()
        .map(|(scenario, browser)| {
            let set: Vec<&Run> = runs.iter().filter(|r| r.scenario == scenario && r.browser == browser).collect();
            Row {
                front: Phase {
                    memory: median_u64(set.iter().map(|r| r.front.memory).collect()),
                    cpu_percent: median_f64(set.iter().map(|r| r.front.cpu_percent).collect()),
                    top: String::new(),
                },
                back: Phase {
                    memory: median_u64(set.iter().map(|r| r.back.memory).collect()),
                    cpu_percent: median_f64(set.iter().map(|r| r.back.cpu_percent).collect()),
                    top: String::new(),
                },
                processes: median_u64(set.iter().map(|r| r.processes as u64).collect()) as usize,
                rounds: set.len(),
                browser,
                scenario,
            }
        })
        .collect()
}

pub fn console_table(rows: &[Row]) -> String {
    let mut out = format!(
        "{:<24} {:<16} {:>10} {:>9} {:>10} {:>9} {:>6}\n",
        "Браузер", "Сценарий", "Экран, МБ", "Экран, %", "Фон, МБ", "Фон, %", "Проц."
    );
    for r in rows {
        out.push_str(&format!(
            "{:<24} {:<16} {:>10} {:>9.2} {:>10} {:>9.2} {:>6}\n",
            r.browser,
            r.scenario,
            mb(r.front.memory),
            r.front.cpu_percent,
            mb(r.back.memory),
            r.back.cpu_percent,
            r.processes
        ));
    }
    out
}

pub fn markdown(rows: &[Row], runs: &[Run], system: &str, rounds: usize, quick: bool) -> String {
    let mut md = String::from("# atom-bench: Atom против Chrome и Brave\n\n");
    md.push_str(&format!(
        "Компьютер: {system}. Прогонов на каждый случай: {rounds}{}. В таблице — медиана.\n\n",
        if quick { ", быстрый режим" } else { "" }
    ));
    md.push_str("«Экран» — окно открыто, страницы загружены. «Фон» — окно свёрнуто. Память — частный рабочий набор всех процессов браузера (как в Диспетчере задач). Процессор — средняя загрузка за фазу, в % от всего процессора.\n\n");
    let mut scenarios: Vec<&str> = Vec::new();
    for r in rows {
        if !scenarios.contains(&r.scenario.as_str()) {
            scenarios.push(&r.scenario);
        }
    }
    for s in scenarios {
        md.push_str(&format!("## {s}\n\n| Браузер | Экран, МБ | Экран, % ЦП | Фон, МБ | Фон, % ЦП | Процессов |\n|---|---:|---:|---:|---:|---:|\n"));
        for r in rows.iter().filter(|r| r.scenario == s) {
            md.push_str(&format!(
                "| {} | {} | {:.2} | {} | {:.2} | {} |\n",
                r.browser,
                mb(r.front.memory),
                r.front.cpu_percent,
                mb(r.back.memory),
                r.back.cpu_percent,
                r.processes
            ));
        }
        md.push('\n');
    }
    md.push_str(&format!("Всего прогонов: {}.\n", runs.len()));
    md
}

pub fn csv(runs: &[Run]) -> String {
    let mut out = String::from("browser;scenario;front_mb;front_cpu_percent;back_mb;back_cpu_percent;processes\n");
    for r in runs {
        out.push_str(&format!(
            "{};{};{};{:.3};{};{:.3};{}\n",
            r.browser,
            r.scenario,
            mb(r.front.memory),
            r.front.cpu_percent,
            mb(r.back.memory),
            r.back.cpu_percent,
            r.processes
        ));
    }
    out
}

/// `2026-12-16_0105` по UTC из секунд Unix.
pub fn utc_stamp(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Алгоритм Говарда Хиннанта: дни с 1970-01-01 → дата.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}_{:02}{:02}", rem / 3600, rem % 3600 / 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps() {
        assert_eq!(utc_stamp(0), "1970-01-01_0000");
        assert_eq!(utc_stamp(1_797_383_100), "2026-12-16_0105");
    }

    #[test]
    fn medians() {
        let run = |b: &str, m: u64, c: f64| Run {
            browser: b.into(),
            scenario: "s".into(),
            front: Phase { memory: m * 1024 * 1024, cpu_percent: c, top: String::new() },
            back: Phase::default(),
            processes: 5,
        };
        let rows = summarize(&[run("A", 100, 1.0), run("A", 300, 3.0), run("A", 200, 2.0), run("B", 50, 0.5)]);
        assert_eq!(rows.len(), 2);
        assert_eq!(mb(rows[0].front.memory), 200);
        assert_eq!(rows[0].front.cpu_percent, 2.0);
        assert_eq!(rows[0].rounds, 3);
        assert!(markdown(&rows, &[], "", 3, false).contains("| A | 200 |"));
    }
}
