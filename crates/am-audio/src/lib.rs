//! # am-audio
//!
//! The computer's sound inputs, for the receive volume of radios behind a sound
//! interface (see `am_host::audio`). Listening happens alongside the modem that decodes
//! the radio, so nothing here changes how an input runs.
//!
//! | System | Listening | Gain |
//! | --- | --- | --- |
//! | macOS | Core Audio, in the format the device already runs in | the device's input volume |
//! | Linux | `arecord` (alsa-utils) on ALSA's `dsnoop`, so the modem must open the card through `dsnoop` too | `amixer` (alsa-utils) |
//! | Windows | WASAPI shared mode | not available yet |
//!
//! On Linux the alsa-utils programs run as separate processes, so the build needs no
//! ALSA library.

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod windows;

#[cfg(target_os = "linux")]
pub use linux::Alsa as System;
#[cfg(target_os = "macos")]
pub use macos::CoreAudio as System;
#[cfg(windows)]
pub use windows::Wasapi as System;

/// Register the computer's sound inputs with the node, where this system has support.
pub fn register(r: &mut am_host::Registry) {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    r.set_sound_inputs(std::sync::Arc::new(System::default()));
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let _ = r;
}
