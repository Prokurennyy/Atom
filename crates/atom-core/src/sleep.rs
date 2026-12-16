//! Лестница сна вкладки (правила 1 и 3).
//!
//! 1. Ушёл с вкладки — она скрыта и не перерисовывается.
//! 2. Через `freeze_after` (по умолчанию 5 минут) — заморожена: скрипты и таймеры стоят.
//! 3. Через N минут — выгружена целиком: остаются только адрес и заголовок.
//!
//! Вкладку держат живой (не замораживают и не выгружают): звук в последние 3 минуты
//! (паузы между треками), сайты «Никогда не усыплять», несохранённый ввод, идущая загрузка.

use std::time::Duration;

/// Заморозка по умолчанию.
pub const FREEZE_DEFAULT_SECS: u32 = 300;
/// Варианты заморозки в настройках: 30 с, 1, 5, 15 минут.
pub const FREEZE_CHOICES: [u32; 4] = [30, 60, 300, 900];
/// Сколько держать вкладку живой после последнего звука: паузы между треками.
pub const AUDIO_HOLD: Duration = Duration::from_secs(180);
/// Как часто перепроверять вкладку, которую что-то держит.
pub const HOLD_RECHECK: Duration = Duration::from_secs(30);

/// Время заморозки из настроек; непонятное значение — по умолчанию.
pub fn freeze_after(secs: u32) -> Duration {
    let secs = if FREEZE_CHOICES.contains(&secs) { secs } else { FREEZE_DEFAULT_SECS };
    Duration::from_secs(secs as u64)
}

/// Звук был недавно: `since_audio` — сколько прошло с последнего звука (None — не было).
pub fn audio_recent(since_audio: Option<Duration>) -> bool {
    since_audio.is_some_and(|d| d < AUDIO_HOLD)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// Видна на экране.
    Active,
    /// Скрыта, ещё живая.
    Hidden,
    /// Заморожена.
    Frozen,
    /// Выгружена: движка нет, 0 МБ.
    Asleep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Ничего не делать; проверить снова через столько (None — пока не изменится состояние).
    Wait(Option<Duration>),
    Freeze,
    Unload,
}

/// Что сделать со скрытой вкладкой, которая скрыта уже `hidden_for`.
/// `hold` — вкладку что-то держит (звук недавно, «Никогда не усыплять», ввод, загрузка).
/// `sleep_minutes` 0 — «Никогда не выгружать».
pub fn next_step(stage: Stage, hidden_for: Duration, hold: bool, freeze_after: Duration, sleep_minutes: u32) -> Step {
    if matches!(stage, Stage::Active | Stage::Asleep) {
        return Step::Wait(None);
    }
    if hold {
        return Step::Wait(Some(HOLD_RECHECK));
    }
    let unload_after = (sleep_minutes > 0).then(|| Duration::from_secs(sleep_minutes as u64 * 60));
    if let Some(limit) = unload_after {
        if hidden_for >= limit {
            return Step::Unload;
        }
    }
    if stage == Stage::Hidden {
        if hidden_for >= freeze_after {
            return Step::Freeze;
        }
        let next = freeze_after - hidden_for;
        return Step::Wait(Some(unload_after.map_or(next, |l| next.min(l - hidden_for))));
    }
    // Заморожена: ждём выгрузки, если она включена.
    Step::Wait(unload_after.map(|limit| limit - hidden_for))
}

#[cfg(test)]
mod tests {
    use super::*;
    const S: fn(u64) -> Duration = Duration::from_secs;
    const F: Duration = Duration::from_secs(300);

    #[test]
    fn ladder_default_five_minutes() {
        assert_eq!(next_step(Stage::Hidden, S(10), false, F, 15), Step::Wait(Some(S(290))));
        assert_eq!(next_step(Stage::Hidden, S(300), false, F, 15), Step::Freeze);
        assert_eq!(next_step(Stage::Frozen, S(400), false, F, 15), Step::Wait(Some(S(500))));
        assert_eq!(next_step(Stage::Frozen, S(900), false, F, 15), Step::Unload);
        // Выгрузка раньше заморозки: 1 минута при заморозке через 5.
        assert_eq!(next_step(Stage::Hidden, S(10), false, F, 1), Step::Wait(Some(S(50))));
        assert_eq!(next_step(Stage::Hidden, S(60), false, F, 1), Step::Unload);
    }

    #[test]
    fn hold_never_and_choices() {
        assert_eq!(next_step(Stage::Hidden, S(99_999), true, F, 5), Step::Wait(Some(HOLD_RECHECK)));
        assert_eq!(next_step(Stage::Frozen, S(99_999), false, F, 0), Step::Wait(None));
        assert_eq!(next_step(Stage::Hidden, S(301), false, F, 0), Step::Freeze);
        assert_eq!(next_step(Stage::Active, S(999), false, F, 1), Step::Wait(None));
        assert_eq!(next_step(Stage::Asleep, S(999), false, F, 1), Step::Wait(None));
        assert_eq!(freeze_after(30), S(30));
        assert_eq!(freeze_after(7), S(300));
    }

    #[test]
    fn audio_gap_between_tracks() {
        assert!(audio_recent(Some(S(5))));
        assert!(audio_recent(Some(S(179))));
        assert!(!audio_recent(Some(S(180))));
        assert!(!audio_recent(None));
    }
}
