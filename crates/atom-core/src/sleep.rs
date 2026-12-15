//! Лестница сна вкладки (правила 1 и 3).
//!
//! 1. Ушёл с вкладки — она скрыта и не перерисовывается.
//! 2. Через 30 секунд — заморожена: скрипты и таймеры стоят, память урезана.
//! 3. Через N минут — выгружена целиком: 0 МБ, остаются только адрес и заголовок.
//!
//! Вкладка, которая играет звук, не засыпает (если так в настройках).

use std::time::Duration;

/// Через сколько заморозить скрытую вкладку.
pub const FREEZE_AFTER: Duration = Duration::from_secs(30);
/// Если вкладка играет звук, проверить снова через столько.
pub const AUDIO_RECHECK: Duration = Duration::from_secs(30);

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
pub fn next_step(stage: Stage, hidden_for: Duration, playing_audio: bool, keep_audio_awake: bool, sleep_minutes: u32) -> Step {
    if matches!(stage, Stage::Active | Stage::Asleep) {
        return Step::Wait(None);
    }
    if playing_audio && keep_audio_awake {
        return Step::Wait(Some(AUDIO_RECHECK));
    }
    let unload_after = (sleep_minutes > 0).then(|| Duration::from_secs(sleep_minutes as u64 * 60));
    if let Some(limit) = unload_after {
        if hidden_for >= limit {
            return Step::Unload;
        }
    }
    if stage == Stage::Hidden {
        if hidden_for >= FREEZE_AFTER {
            return Step::Freeze;
        }
        return Step::Wait(Some(FREEZE_AFTER - hidden_for));
    }
    // Заморожена: ждём выгрузки, если она включена.
    Step::Wait(unload_after.map(|limit| limit - hidden_for))
}

#[cfg(test)]
mod tests {
    use super::*;
    const S: fn(u64) -> Duration = Duration::from_secs;

    #[test]
    fn ladder() {
        assert_eq!(next_step(Stage::Hidden, S(10), false, true, 5), Step::Wait(Some(S(20))));
        assert_eq!(next_step(Stage::Hidden, S(30), false, true, 5), Step::Freeze);
        assert_eq!(next_step(Stage::Frozen, S(60), false, true, 5), Step::Wait(Some(S(240))));
        assert_eq!(next_step(Stage::Frozen, S(300), false, true, 5), Step::Unload);
        assert_eq!(next_step(Stage::Hidden, S(400), false, true, 5), Step::Unload);
    }

    #[test]
    fn audio_and_never() {
        assert_eq!(next_step(Stage::Hidden, S(999), true, true, 5), Step::Wait(Some(AUDIO_RECHECK)));
        assert_eq!(next_step(Stage::Hidden, S(999), true, false, 5), Step::Unload);
        assert_eq!(next_step(Stage::Frozen, S(99_999), false, true, 0), Step::Wait(None));
        assert_eq!(next_step(Stage::Hidden, S(31), false, true, 0), Step::Freeze);
        assert_eq!(next_step(Stage::Active, S(999), false, true, 1), Step::Wait(None));
        assert_eq!(next_step(Stage::Asleep, S(999), false, true, 1), Step::Wait(None));
    }
}
