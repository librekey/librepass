//! Local settings menu: Change PIN / About / Back.
//!
//! Adapted from LibreKey's board menu: LibrePass identifies over USB/TCP only
//! (no BLE), so the "Unpair BLE" slot becomes an "About" info screen.

use crate::board::keypad::Key;

/// Menu entries shown on the OLED.
pub const MENU_ITEMS: [&str; 3] = ["Change PIN", "About", "Back"];

/// Action requested by a menu key press.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuAction {
    None,
    ChangePin,
    About,
    Close,
}

/// Three-item settings menu. `2` = up, `8` = down, `#` = select,
/// `*` (or any long press) = back/close.
#[derive(Debug, Clone)]
pub struct Menu {
    open: bool,
    index: u8,
}

impl Menu {
    pub const fn new() -> Self {
        Self {
            open: false,
            index: 0,
        }
    }

    pub fn open(&mut self) {
        self.open = true;
        self.index = 0;
    }

    pub fn close(&mut self) {
        self.open = false;
    }

    pub fn is_open(&self) -> bool {
        self.open
    }

    pub fn index(&self) -> u8 {
        self.index
    }

    pub fn items(&self) -> &'static [&'static str] {
        &MENU_ITEMS
    }

    pub fn handle_key(&mut self, key: Key, long: bool) -> MenuAction {
        if !self.open {
            return MenuAction::None;
        }
        if long {
            self.close();
            return MenuAction::Close;
        }
        match key {
            Key::K2 => {
                self.index = self.index.saturating_sub(1);
                MenuAction::None
            }
            Key::K8 => {
                let max = (MENU_ITEMS.len() - 1) as u8;
                if self.index < max {
                    self.index += 1;
                }
                MenuAction::None
            }
            Key::KHash => match self.index {
                0 => {
                    self.close();
                    MenuAction::ChangePin
                }
                1 => {
                    self.close();
                    MenuAction::About
                }
                _ => {
                    self.close();
                    MenuAction::Close
                }
            },
            Key::KStar | Key::K5 => {
                self.close();
                MenuAction::Close
            }
            _ => MenuAction::None,
        }
    }
}

impl Default for Menu {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_navigate_select() {
        let mut m = Menu::new();
        assert_eq!(m.handle_key(Key::KHash, false), MenuAction::None);
        m.open();
        assert!(m.is_open());
        assert_eq!(m.index(), 0);
        assert_eq!(m.handle_key(Key::K8, false), MenuAction::None);
        assert_eq!(m.index(), 1);
        assert_eq!(m.handle_key(Key::K8, false), MenuAction::None);
        assert_eq!(m.index(), 2);
        assert_eq!(m.handle_key(Key::K8, false), MenuAction::None);
        assert_eq!(m.index(), 2);
        assert_eq!(m.handle_key(Key::K2, false), MenuAction::None);
        assert_eq!(m.index(), 1);
        assert_eq!(m.handle_key(Key::KHash, false), MenuAction::About);
        assert!(!m.is_open());
    }

    #[test]
    fn change_pin_and_back() {
        let mut m = Menu::new();
        m.open();
        assert_eq!(m.handle_key(Key::KHash, false), MenuAction::ChangePin);
        assert!(!m.is_open());
        m.open();
        assert_eq!(m.handle_key(Key::K2, false), MenuAction::None);
        assert_eq!(m.index(), 0);
        m.open();
        assert_eq!(m.handle_key(Key::KStar, false), MenuAction::Close);
        assert!(!m.is_open());
    }

    #[test]
    fn long_press_closes() {
        let mut m = Menu::new();
        m.open();
        assert_eq!(m.handle_key(Key::K8, true), MenuAction::Close);
        assert!(!m.is_open());
    }
}
