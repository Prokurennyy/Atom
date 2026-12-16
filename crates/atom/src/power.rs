//! Связь с Windows: режим эффективности процессов и нехватка памяти.
//!
//! - Режим эффективности (EcoQoS) — тот же, что ставит Edge фоновым вкладкам и что
//!   показывает листик в Диспетчере задач: Windows держит процесс на экономичных
//!   частотах и ядрах. Включаем свёрнутому Atom и замороженным вкладкам.
//! - Нехватка памяти: отдельный поток спит в ожидании сигнала Windows «памяти мало»
//!   и процессор не тратит (правило 3). По сигналу Atom усыпляет фоновые вкладки.

/// Включить или снять режим эффективности для процесса.
#[cfg(windows)]
pub fn set_eco(pid: u32, on: bool) {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{
            OpenProcess, ProcessPowerThrottling, SetProcessInformation, PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            PROCESS_POWER_THROTTLING_EXECUTION_SPEED, PROCESS_POWER_THROTTLING_STATE, PROCESS_SET_INFORMATION,
        },
    };
    unsafe {
        let h = OpenProcess(PROCESS_SET_INFORMATION, 0, pid);
        if h.is_null() {
            return;
        }
        // Снимая режим, возвращаем решение системе и движку, а не запрещаем экономию.
        let mask = if on { PROCESS_POWER_THROTTLING_EXECUTION_SPEED } else { 0 };
        let state = PROCESS_POWER_THROTTLING_STATE { Version: PROCESS_POWER_THROTTLING_CURRENT_VERSION, ControlMask: mask, StateMask: mask };
        SetProcessInformation(
            h,
            ProcessPowerThrottling,
            &state as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<PROCESS_POWER_THROTTLING_STATE>() as u32,
        );
        CloseHandle(h);
    }
}

#[cfg(not(windows))]
pub fn set_eco(_pid: u32, _on: bool) {}

/// Насколько занята память компьютера, % (как «Память» во вкладке «Производительность»).
#[cfg(windows)]
pub fn memory_load() -> u32 {
    use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    unsafe {
        let mut m: MEMORYSTATUSEX = std::mem::zeroed();
        m.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
        if GlobalMemoryStatusEx(&mut m) != 0 {
            m.dwMemoryLoad
        } else {
            0
        }
    }
}

#[cfg(not(windows))]
pub fn memory_load() -> u32 {
    0
}

/// С какой занятости памяти считать, что её мало.
pub const PRESSURE_PERCENT: u32 = 88;

/// Поток, который ждёт сигнала Windows «памяти мало». После сигнала — пауза минуту,
/// чтобы не дёргаться, пока система сама освобождает память.
#[cfg(windows)]
pub fn spawn_low_memory_watch(on_low: impl Fn() + Send + 'static) {
    use windows_sys::Win32::System::{
        Memory::{CreateMemoryResourceNotification, LowMemoryResourceNotification},
        Threading::{WaitForSingleObject, INFINITE},
    };
    std::thread::spawn(move || unsafe {
        let handle = CreateMemoryResourceNotification(LowMemoryResourceNotification);
        if handle.is_null() {
            return;
        }
        loop {
            if WaitForSingleObject(handle, INFINITE) != 0 {
                return;
            }
            on_low();
            std::thread::sleep(std::time::Duration::from_secs(60));
        }
    });
}

#[cfg(not(windows))]
pub fn spawn_low_memory_watch(_on_low: impl Fn() + Send + 'static) {}
