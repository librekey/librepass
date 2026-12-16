//! SSD1306-style 128x64 1-bit framebuffer, 5x7 ASCII font and screen
//! renderers (ported from LibreKey's `librekey-ui` crate).
//!
//! The framebuffer layout matches SSD1306 page addressing: 8 pages of
//! 128 bytes, bit 0 of each byte is the top pixel of the page. The simulator
//! paints the same 128x64 picture into a GPUI canvas (no I2C involved); the
//! [`SSD1306_INIT`] / [`page_header`] helpers are kept so the buffer is
//! byte-for-byte what the firmware would flush to the real panel.

use crate::board::menu::Menu;
use crate::board::pin_entry::PinEntry;

/// Default 7-bit I2C address of a 0.96" SSD1306 module (SA0 = 0).
pub const SSD1306_ADDR: u8 = 0x3C;
/// Bytes in one SSD1306 page.
pub const SSD1306_PAGE_STRIDE: usize = 128;

/// SSD1306 initialisation command bytes (each sent with control byte `0x00`).
///
/// 128x64, internal charge pump, horizontal addressing, normal orientation.
pub const SSD1306_INIT: &[u8] = &[
    0xAE, // display off
    0xD5, 0x80, // clock div
    0xA8, 0x3F, // multiplex 64
    0xD3, 0x00, // display offset 0
    0x40, // start line 0
    0x8D, 0x14, // charge pump on
    0x20, 0x00, // horizontal addressing
    0xA1, // segment remap
    0xC8, // COM scan dec
    0xDA, 0x12, // COM pins
    0x81, 0xCF, // contrast
    0xD9, 0xF1, // precharge
    0xDB, 0x40, // VCOMH
    0xA4, // resume from RAM
    0xA6, // normal (not inverted)
    0x2E, // deactivate scroll
    0xAF, // display on
];

/// Command header selecting `page` (0..8) with column address 0.
/// `B0..B7` = page start, `00` = low column nibble 0, `10` = high nibble 0.
pub const fn page_header(page: u8) -> [u8; 4] {
    [0x00, 0xB0 | (page & 0x07), 0x00, 0x10]
}

/// Extra on-screen note after a rejected submit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinNotice {
    None,
    TooShort,
}

/// 128x64 monochrome framebuffer.
#[derive(Clone)]
pub struct DisplayBuffer {
    pages: [[u8; SSD1306_PAGE_STRIDE]; 8],
}

impl DisplayBuffer {
    pub const fn new() -> Self {
        Self {
            pages: [[0u8; SSD1306_PAGE_STRIDE]; 8],
        }
    }

    pub fn clear(&mut self) {
        self.pages = [[0u8; SSD1306_PAGE_STRIDE]; 8];
    }

    pub fn page(&self, page: usize) -> &[u8; SSD1306_PAGE_STRIDE] {
        &self.pages[page]
    }

    /// Raw page data (8 pages x 128 bytes), ready to send after `0x40`.
    pub fn pages(&self) -> &[[u8; SSD1306_PAGE_STRIDE]; 8] {
        &self.pages
    }

    pub fn page_differs(&self, page: usize, other: &Self) -> bool {
        self.pages[page] != other.pages[page]
    }

    /// Copy one 128-byte page from `other`.
    pub fn copy_page_from(&mut self, page: usize, other: &Self) {
        self.pages[page].copy_from_slice(&other.pages[page]);
    }

    pub fn set_pixel(&mut self, x: i32, y: i32, on: bool) {
        if x < 0 || y < 0 || x >= 128 || y >= 64 {
            return;
        }
        let px = x as usize;
        let py = y as usize;
        let mask = 1u8 << (py & 7);
        if on {
            self.pages[py >> 3][px] |= mask;
        } else {
            self.pages[py >> 3][px] &= !mask;
        }
    }

    pub fn get_pixel(&self, x: i32, y: i32) -> bool {
        if x < 0 || y < 0 || x >= 128 || y >= 64 {
            return false;
        }
        let px = x as usize;
        let py = y as usize;
        self.pages[py >> 3][px] & (1u8 << (py & 7)) != 0
    }

    /// Draw one character with the 5x7 font scaled by `scale` (1 or 2).
    /// Returns the x position after the glyph (6*scale pixels advance).
    pub fn draw_char(&mut self, x: i32, y: i32, ch: char, scale: i32) -> i32 {
        let scale = if scale < 1 { 1 } else { scale };
        let cols = glyph(ch);
        for (ci, bits) in cols.iter().enumerate() {
            for row in 0..8i32 {
                if bits & (1u8 << row) != 0 {
                    let px = x + ci as i32 * scale;
                    let py = y + row * scale;
                    for dx in 0..scale {
                        for dy in 0..scale {
                            self.set_pixel(px + dx, py + dy, true);
                        }
                    }
                }
            }
        }
        x + 6 * scale
    }

    /// Draw an ASCII string clipped to the 128-pixel width.
    pub fn draw_str(&mut self, x: i32, y: i32, s: &str, scale: i32) -> i32 {
        let mut cx = x;
        let scale = if scale < 1 { 1 } else { scale };
        for ch in s.chars() {
            if cx >= 128 {
                break;
            }
            cx = self.draw_char(cx, y, ch, scale);
        }
        cx
    }

    /// Pixel width of `s` at `scale` (glyph advance minus trailing gap).
    pub fn text_width(s: &str, scale: i32) -> i32 {
        let n = s.chars().count() as i32;
        if n == 0 { 0 } else { n * 6 * scale - scale }
    }

    pub fn draw_str_centered(&mut self, y: i32, s: &str, scale: i32) {
        let w = Self::text_width(s, scale);
        let x = (128 - w) / 2;
        self.draw_str(x.max(0), y, s, scale);
    }
}

impl Default for DisplayBuffer {
    fn default() -> Self {
        Self::new()
    }
}

/// Build the 5x7 glyph as 5 column bytes (bit 0 = top row). Lowercase input
/// is folded to uppercase; unknown characters render as `?`.
pub fn glyph(ch: char) -> [u8; 5] {
    let c = ch.to_ascii_uppercase();
    match c {
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00],
        '!' => [0x00, 0x00, 0x5F, 0x00, 0x00],
        '#' => [0x14, 0x7F, 0x14, 0x7F, 0x14],
        '%' => [0x23, 0x13, 0x08, 0x64, 0x62],
        '(' => [0x00, 0x1C, 0x22, 0x41, 0x00],
        ')' => [0x00, 0x41, 0x22, 0x1C, 0x00],
        '*' => [0x14, 0x08, 0x3E, 0x08, 0x14],
        '+' => [0x08, 0x08, 0x3E, 0x08, 0x08],
        ',' => [0x00, 0x50, 0x30, 0x00, 0x00],
        '-' => [0x08, 0x08, 0x08, 0x08, 0x08],
        '.' => [0x00, 0x00, 0x60, 0x00, 0x00],
        '/' => [0x20, 0x10, 0x08, 0x04, 0x02],
        '0' => [0x3E, 0x51, 0x49, 0x45, 0x3E],
        '1' => [0x00, 0x42, 0x7F, 0x40, 0x00],
        '2' => [0x42, 0x61, 0x51, 0x49, 0x46],
        '3' => [0x21, 0x41, 0x45, 0x4B, 0x31],
        '4' => [0x18, 0x14, 0x12, 0x7F, 0x10],
        '5' => [0x27, 0x45, 0x45, 0x45, 0x39],
        '6' => [0x3C, 0x4A, 0x49, 0x49, 0x30],
        '7' => [0x01, 0x71, 0x09, 0x05, 0x03],
        '8' => [0x36, 0x49, 0x49, 0x49, 0x36],
        '9' => [0x06, 0x49, 0x49, 0x29, 0x1E],
        ':' => [0x00, 0x36, 0x36, 0x00, 0x00],
        '<' => [0x08, 0x14, 0x22, 0x41, 0x00],
        '=' => [0x14, 0x14, 0x14, 0x14, 0x14],
        '>' => [0x00, 0x41, 0x22, 0x14, 0x08],
        '?' => [0x02, 0x01, 0x51, 0x09, 0x06],
        '[' => [0x00, 0x7F, 0x41, 0x41, 0x00],
        ']' => [0x00, 0x41, 0x41, 0x7F, 0x00],
        '_' => [0x40, 0x40, 0x40, 0x40, 0x40],
        'A' => [0x7E, 0x11, 0x11, 0x11, 0x7E],
        'B' => [0x7F, 0x49, 0x49, 0x49, 0x36],
        'C' => [0x3E, 0x41, 0x41, 0x41, 0x22],
        'D' => [0x7F, 0x41, 0x41, 0x22, 0x1C],
        'E' => [0x7F, 0x49, 0x49, 0x49, 0x41],
        'F' => [0x7F, 0x09, 0x09, 0x09, 0x01],
        'G' => [0x3E, 0x41, 0x49, 0x49, 0x7A],
        'H' => [0x7F, 0x08, 0x08, 0x08, 0x7F],
        'I' => [0x00, 0x41, 0x7F, 0x41, 0x00],
        'J' => [0x20, 0x40, 0x41, 0x3F, 0x01],
        'K' => [0x7F, 0x08, 0x14, 0x22, 0x41],
        'L' => [0x7F, 0x40, 0x40, 0x40, 0x40],
        'M' => [0x7F, 0x02, 0x0C, 0x02, 0x7F],
        'N' => [0x7F, 0x04, 0x08, 0x10, 0x7F],
        'O' => [0x3E, 0x41, 0x41, 0x41, 0x3E],
        'P' => [0x7F, 0x09, 0x09, 0x09, 0x06],
        'Q' => [0x3E, 0x41, 0x51, 0x21, 0x5E],
        'R' => [0x7F, 0x09, 0x19, 0x29, 0x46],
        'S' => [0x46, 0x49, 0x49, 0x49, 0x31],
        'T' => [0x01, 0x01, 0x7F, 0x01, 0x01],
        'U' => [0x3F, 0x40, 0x40, 0x40, 0x3F],
        'V' => [0x1F, 0x20, 0x40, 0x20, 0x1F],
        'W' => [0x3F, 0x40, 0x38, 0x40, 0x3F],
        'X' => [0x63, 0x14, 0x08, 0x14, 0x63],
        'Y' => [0x07, 0x08, 0x70, 0x08, 0x07],
        'Z' => [0x61, 0x51, 0x49, 0x45, 0x43],
        _ => [0x02, 0x01, 0x51, 0x09, 0x06], // '?'
    }
}

/// Idle screen: product name and the menu hint.
pub fn render_idle(fb: &mut DisplayBuffer) {
    fb.clear();
    fb.draw_str_centered(6, "LibrePass", 2);
    fb.draw_str_centered(28, "Passkey", 1);
    fb.draw_str_centered(50, "Hold # = menu", 1);
}

/// Touch confirmation screen built from [`librekey_core::ui::UiView`] lines.
pub fn render_touch(fb: &mut DisplayBuffer, line1: &str, line2: &str) {
    fb.clear();
    fb.draw_str_centered(2, line1, 1);
    fb.draw_str_centered(14, line2, 1);
    fb.draw_str_centered(38, "# Confirm", 1);
    fb.draw_str_centered(51, "* Deny", 1);
}

/// Onboard PIN entry screen: title, optional sub-line (e.g. retries),
/// masked digits and key hints.
pub fn render_pin(
    fb: &mut DisplayBuffer,
    title: &str,
    sub: &str,
    entry: &PinEntry,
    notice: PinNotice,
) {
    fb.clear();
    fb.draw_str_centered(0, title, 1);
    if !sub.is_empty() {
        fb.draw_str_centered(10, sub, 1);
    }
    let n = entry.len();
    let shown = n.min(10);
    if shown > 0 {
        let w = shown as i32 * 6 * 2 - 2;
        let mut x = (128 - w) / 2;
        for _ in 0..shown {
            x = fb.draw_char(x, 22, '*', 2);
        }
    }
    if n > 10 {
        let mut tmp = [0u8; 8];
        let mut v = n - 10;
        let mut i = tmp.len();
        while v > 0 && i > 1 {
            i -= 1;
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
        }
        i -= 1;
        tmp[i] = b'+';
        let tail = core::str::from_utf8(&tmp[i..]).unwrap_or("+");
        // Draw "+N" right after the dots.
        let dots_w = shown as i32 * 6 * 2 - 2;
        fb.draw_str((128 + dots_w) / 2 + 2, 22, tail, 1);
    }
    fb.draw_str_centered(46, "# OK  * Del", 1);
    match notice {
        PinNotice::None => fb.draw_str_centered(56, "Hold * = Esc", 1),
        PinNotice::TooShort => fb.draw_str_centered(56, "Min 4 digits", 1),
    }
}

/// Settings menu screen.
pub fn render_menu(fb: &mut DisplayBuffer, menu: &Menu) {
    fb.clear();
    fb.draw_str_centered(0, "Settings", 1);
    for (i, item) in menu.items().iter().enumerate() {
        let y = 14 + i as i32 * 13;
        if i as u8 == menu.index() {
            fb.draw_str(6, y, ">", 1);
        }
        fb.draw_str(18, y, item, 1);
    }
    fb.draw_str_centered(55, "# Select * Back", 1);
}

/// Two-line transient message (e.g. "PIN UPDATED" / "LibrePass").
pub fn render_message(fb: &mut DisplayBuffer, line1: &str, line2: &str) {
    fb.clear();
    if line1.chars().count() <= 10 {
        fb.draw_str_centered(18, line1, 2);
    } else {
        fb.draw_str_centered(22, line1, 1);
    }
    fb.draw_str_centered(44, line2, 1);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pixels_clip_and_address() {
        let mut fb = DisplayBuffer::new();
        fb.set_pixel(0, 0, true);
        assert!(fb.get_pixel(0, 0));
        assert_eq!(fb.page(0)[0], 0x01);
        fb.set_pixel(127, 63, true);
        assert!(fb.get_pixel(127, 63));
        assert_eq!(fb.page(7)[127], 0x80);
        fb.set_pixel(127, 63, false);
        assert!(!fb.get_pixel(127, 63));
        fb.set_pixel(-1, 0, true);
        fb.set_pixel(128, 0, true);
        fb.set_pixel(0, 64, true);
        assert_eq!(fb.page(0)[0], 0x01);
    }

    #[test]
    fn draw_str_produces_pixels_and_clips() {
        let mut fb = DisplayBuffer::new();
        let end = fb.draw_str(0, 0, "A", 1);
        assert_eq!(end, 6);
        let any = (0..6).any(|x| (0..8).any(|y| fb.get_pixel(x, y)));
        assert!(any);
        // Long strings clip instead of panicking.
        let mut fb2 = DisplayBuffer::new();
        fb2.draw_str(120, 60, "WWWWWWWWWW", 2);
        // Lowercase folds to uppercase.
        assert_eq!(glyph('a'), glyph('A'));
        assert_eq!(glyph('?'), glyph('\u{7f}'));
    }

    #[test]
    fn renderers_paint_and_differ() {
        let mut idle = DisplayBuffer::new();
        render_idle(&mut idle);
        assert!(idle.pages().iter().any(|p| p.iter().any(|&b| b != 0)));

        let mut touch = DisplayBuffer::new();
        render_touch(&mut touch, "[USB] Register?", "example.com");
        assert_ne!(touch.pages(), idle.pages());

        let mut pin = DisplayBuffer::new();
        let mut entry = PinEntry::new();
        entry.push_digit(1, 8);
        entry.push_digit(2, 8);
        render_pin(
            &mut pin,
            "[USB] Enter PIN",
            "Tries left: 7",
            &entry,
            PinNotice::None,
        );
        let mut pin2 = DisplayBuffer::new();
        render_pin(
            &mut pin2,
            "[USB] Enter PIN",
            "Tries left: 7",
            &entry,
            PinNotice::TooShort,
        );
        assert_ne!(pin.pages(), pin2.pages());

        let mut menu = Menu::new();
        menu.open();
        let mut m = DisplayBuffer::new();
        render_menu(&mut m, &menu);
        assert!(m.pages().iter().any(|p| p.iter().any(|&b| b != 0)));

        let mut msg = DisplayBuffer::new();
        render_message(&mut msg, "PIN UPDATED", "Press any key");
        assert!(msg.pages().iter().any(|p| p.iter().any(|&b| b != 0)));
    }

    #[test]
    fn page_header_encodes_page() {
        assert_eq!(page_header(0), [0x00, 0xB0, 0x00, 0x10]);
        assert_eq!(page_header(3), [0x00, 0xB3, 0x00, 0x10]);
        assert_eq!(page_header(7), [0x00, 0xB7, 0x00, 0x10]);
    }

    #[test]
    fn diff_detects_changed_page_only() {
        let a = DisplayBuffer::new();
        let mut b = DisplayBuffer::new();
        b.set_pixel(5, 40, true); // page 5
        assert!(!a.page_differs(0, &b));
        assert!(a.page_differs(5, &b));
    }
}
