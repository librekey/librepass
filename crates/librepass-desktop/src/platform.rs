//! Native product platform for `librepass-core`: OS randomness plus
//! interactive presence / onboard PIN prompts.
//!
//! The core prompts are surfaced to the GPUI thread through the shared
//! [`PresenceSignal`]: the UI polls `is_waiting()` /
//! `request_text()` for a touch confirmation and `pin_request()` for a PIN
//! prompt, and answers with `approve`/`cancel` or
//! `submit_pin`/`cancel_pin`.

use std::sync::Arc;

use librekey_core::platform::{Prompt, PromptSink, Rng, UiPlatform, UserEvent, UserInput};
use librepass_core::platform::{DesktopPlatform, PresenceMode, PresenceSignal};
use librepass_runtime::DevicePlatform;

/// Product platform: `DesktopPlatform` in interactive mode, with its
/// `PresenceSignal` shared with the UI.
pub struct ProductPlatform {
    inner: DesktopPlatform,
    signal: Arc<PresenceSignal>,
}

impl Default for ProductPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl ProductPlatform {
    pub fn new() -> Self {
        let inner = DesktopPlatform::new(PresenceMode::Interactive);
        let signal = inner.signal();
        Self { inner, signal }
    }

    /// Handle used by the UI (and tests) to observe/answer prompts.
    pub fn signal(&self) -> Arc<PresenceSignal> {
        Arc::clone(&self.signal)
    }
}

impl Rng for ProductPlatform {
    fn fill_random(&mut self, out: &mut [u8]) {
        self.inner.fill_random(out);
    }
}

impl PromptSink for ProductPlatform {
    fn set_prompt(&mut self, prompt: Prompt<'_>) {
        self.inner.set_prompt(prompt);
    }
}

impl UserInput for ProductPlatform {
    fn poll_user(&mut self) -> UserEvent {
        self.inner.poll_user()
    }
}

impl UiPlatform for ProductPlatform {
    fn has_display(&self) -> bool {
        self.inner.has_display()
    }
}

impl DevicePlatform for ProductPlatform {}
