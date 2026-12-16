//! Personal items vault page (保险箱) for LibrePass Desktop: passwords, notes,
//! cards, Wi-Fi, SSH keys and TOTP, backed by the `librepass-vault` crate
//! (`.zkv` format).
//!
//! Layout:
//! * this file — page state, editor state machine, key handling and mutations;
//! * [`labels`] — pure display helpers (Chinese field/template labels, masking,
//!   summaries, element-id hashing);
//! * [`render`] — GPUI rendering split into page/locked/list (`render`),
//!   detail panel (`render::detail`), modals (`render::modals`) and the item
//!   editor (`render::editor`);
//! * [`tests`] — pure logic tests (no GPU/window required).

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use librepass_vault::model::{
    FieldKind, Item, builtin_templates, instantiate_template, template_display_name,
};
use librepass_vault::search::Filter;
use librepass_vault::{Vault, clipboard, otpauth, password, totp};

use super::*;

mod labels;
mod render;
#[cfg(test)]
mod tests;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn push_char(target: &mut String, ev: &KeyDownEvent, max: usize) {
    if ev.keystroke.modifiers.control
        || ev.keystroke.modifiers.platform
        || ev.keystroke.modifiers.alt
    {
        return;
    }
    if let Some(s) = ev.keystroke.key_char.as_deref()
        && let Some(c) = s.chars().next()
        && !c.is_control()
        && target.chars().count() < max
    {
        target.push(c);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditorFocus {
    Title,
    Field(usize),
}

struct EditorState {
    draft: Item,
    is_new: bool,
    focus: EditorFocus,
}

impl EditorState {
    fn new_from_template(template_id: &str) -> Self {
        let fields = instantiate_template(template_id).unwrap_or_default();
        Self {
            draft: Item {
                id: None,
                template_id: template_id.to_string(),
                title: String::new(),
                fields,
                favorite: false,
                created_at: 0,
                updated_at: 0,
            },
            is_new: true,
            focus: EditorFocus::Title,
        }
    }

    fn from_item(item: Item) -> Self {
        Self {
            draft: item,
            is_new: false,
            focus: EditorFocus::Title,
        }
    }

    fn focus_order_len(&self) -> usize {
        1 + self.draft.fields.len()
    }

    fn focus_index(&self) -> usize {
        match self.focus {
            EditorFocus::Title => 0,
            EditorFocus::Field(i) => i + 1,
        }
    }

    fn set_focus_index(&mut self, idx: usize) {
        self.focus = if idx == 0 {
            EditorFocus::Title
        } else {
            EditorFocus::Field((idx - 1).min(self.draft.fields.len().saturating_sub(1)))
        };
    }

    fn active_value_mut(&mut self) -> Option<&mut String> {
        match self.focus {
            EditorFocus::Title => Some(&mut self.draft.title),
            EditorFocus::Field(i) => self.draft.fields.get_mut(i).map(|f| &mut f.value),
        }
    }
}

pub(crate) struct VaultPage {
    path: PathBuf,
    vault: Option<Vault>,
    items: Vec<Item>,
    unlock_input: String,
    unlock_focus: bool,
    error: Option<String>,
    selected: Option<i64>,
    search: String,
    search_focus: bool,
    template_filter: Option<String>,
    picker_open: bool,
    editor: Option<EditorState>,
    editor_reveal: bool,
    delete_target: Option<i64>,
    reveal_selected: bool,
    last_tick_sec: u64,
    notice: Option<(String, Instant)>,
}

impl VaultPage {
    /// Create the page state. When a non-empty passphrase is supplied the
    /// vault is opened automatically — or created on first launch.
    pub(crate) fn new(path: PathBuf, passphrase: Option<&str>) -> Self {
        let mut page = Self {
            path,
            vault: None,
            items: Vec::new(),
            unlock_input: String::new(),
            unlock_focus: false,
            error: None,
            selected: None,
            search: String::new(),
            search_focus: false,
            template_filter: None,
            picker_open: false,
            editor: None,
            editor_reveal: false,
            delete_target: None,
            reveal_selected: false,
            last_tick_sec: 0,
            notice: None,
        };
        if let Some(pw) = passphrase.filter(|p| !p.is_empty()) {
            page.open_or_create(pw);
        }
        page
    }

    pub(crate) fn path(&self) -> &std::path::Path {
        &self.path
    }

    pub(crate) fn item_count(&self) -> usize {
        if self.vault.is_some() {
            self.items.len()
        } else {
            0
        }
    }

    pub(crate) fn flash(&mut self, msg: impl Into<String>, cx: &mut Context<AppView>) {
        self.notice = Some((msg.into(), Instant::now()));
        cx.notify();
    }

    fn open_or_create(&mut self, passphrase: &str) -> bool {
        self.error = None;
        let res = if self.path.exists() {
            Vault::open(&self.path, passphrase).map(|v| (v, false))
        } else {
            if let Some(parent) = self.path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            Vault::create(&self.path, passphrase).map(|v| (v, true))
        };
        match res {
            Ok((vault, created)) => {
                self.vault = Some(vault);
                self.selected = None;
                self.reload();
                self.notice = Some((
                    if created {
                        "已创建保险箱".to_string()
                    } else {
                        "保险箱已解锁".to_string()
                    },
                    Instant::now(),
                ));
                true
            }
            Err(librepass_vault::Error::BadPassphrase) => {
                self.error = Some("口令不正确，请重试".to_string());
                false
            }
            Err(e) => {
                self.error = Some(format!("无法打开保险箱：{e}"));
                false
            }
        }
    }

    fn reload(&mut self) {
        let Some(vault) = self.vault.as_ref() else {
            self.items.clear();
            return;
        };
        let query = self.search.trim();
        let filter = Filter {
            query: if query.is_empty() {
                None
            } else {
                Some(query.to_string())
            },
            template_id: self.template_filter.clone(),
            favorite_only: false,
        };
        match vault.items(&filter) {
            Ok(items) => {
                self.items = items;
                if self
                    .selected
                    .is_none_or(|id| !self.items.iter().any(|i| i.id == Some(id)))
                {
                    self.selected = self.items.first().and_then(|i| i.id);
                    self.reveal_selected = false;
                }
                self.error = None;
            }
            Err(e) => {
                self.error = Some(format!("读取条目失败：{e}"));
            }
        }
    }

    fn selected_item(&self) -> Option<Item> {
        self.selected
            .and_then(|id| self.items.iter().find(|i| i.id == Some(id)))
            .cloned()
    }

    /// Called from the UI pump every 16 ms: returns true when something
    /// time-dependent needs a repaint (TOTP countdown / notice expiry).
    pub(crate) fn tick(&mut self) -> bool {
        let mut dirty = false;
        let now = unix_now();
        if now != self.last_tick_sec {
            self.last_tick_sec = now;
            if let Some(item) = self.selected_item()
                && item
                    .fields
                    .iter()
                    .any(|f| f.kind == FieldKind::Totp && !f.value.trim().is_empty())
            {
                dirty = true;
            }
        }
        if let Some((_, at)) = &self.notice
            && at.elapsed() >= Duration::from_secs(3)
        {
            self.notice = None;
            dirty = true;
        }
        dirty
    }

    // ---- key handling ---------------------------------------------------------

    pub(crate) fn handle_key(&mut self, ev: &KeyDownEvent, cx: &mut Context<AppView>) {
        let key = ev.keystroke.key.as_str();

        // Locked: the passphrase field is the only input.
        if self.vault.is_none() {
            if key == "enter" {
                let pw = std::mem::take(&mut self.unlock_input);
                if pw.is_empty() {
                    self.error = Some("请输入口令".to_string());
                    self.unlock_input = pw;
                } else if !self.open_or_create(&pw) {
                    self.unlock_input = pw;
                }
                cx.notify();
                return;
            }
            if key == "backspace" {
                self.unlock_input.pop();
                self.error = None;
                cx.notify();
                return;
            }
            if key == "escape" {
                self.unlock_input.clear();
                self.error = None;
                cx.notify();
                return;
            }
            push_char(&mut self.unlock_input, ev, 128);
            self.error = None;
            cx.notify();
            return;
        }

        if let Some(target) = self.delete_target {
            if key == "escape" {
                self.delete_target = None;
                cx.notify();
            } else if key == "enter" {
                self.delete_target = None;
                if let Some(vault) = self.vault.as_ref() {
                    match vault.delete(target) {
                        Ok(()) => {
                            if self.selected == Some(target) {
                                self.selected = None;
                            }
                            self.reload();
                            self.notice = Some(("条目已删除".to_string(), Instant::now()));
                        }
                        Err(e) => self.error = Some(format!("删除失败：{e}")),
                    }
                }
                cx.notify();
            }
            return;
        }

        if self.editor.is_some() {
            if key == "escape" {
                self.editor = None;
                cx.notify();
                return;
            }
            if key == "enter" {
                self.save_editor();
                cx.notify();
                return;
            }
            if key == "tab" {
                if let Some(ed) = self.editor.as_mut() {
                    let len = ed.focus_order_len();
                    let cur = ed.focus_index();
                    let next = if ev.keystroke.modifiers.shift {
                        (cur + len - 1) % len
                    } else {
                        (cur + 1) % len
                    };
                    ed.set_focus_index(next);
                }
                cx.notify();
                return;
            }
            if key == "backspace" {
                if let Some(ed) = self.editor.as_mut()
                    && let Some(v) = ed.active_value_mut()
                {
                    v.pop();
                }
                cx.notify();
                return;
            }
            if let Some(ed) = self.editor.as_mut()
                && let Some(v) = ed.active_value_mut()
            {
                push_char(v, ev, 4096);
            }
            cx.notify();
            return;
        }

        if self.picker_open {
            if key == "escape" {
                self.picker_open = false;
                cx.notify();
            }
            return;
        }

        if self.search_focus {
            if key == "escape" || key == "enter" {
                self.search_focus = false;
                cx.notify();
                return;
            }
            if key == "backspace" {
                self.search.pop();
                self.reload();
                cx.notify();
                return;
            }
            if !ev.keystroke.modifiers.control
                && !ev.keystroke.modifiers.platform
                && !ev.keystroke.modifiers.alt
                && let Some(s) = ev.keystroke.key_char.as_deref()
                && let Some(c) = s.chars().next()
                && !c.is_control()
            {
                if self.search.chars().count() < 64 {
                    self.search.push(c);
                    self.reload();
                }
                cx.notify();
            }
            return;
        }

        match key {
            "n" => {
                self.picker_open = true;
                cx.notify();
            }
            "/" => {
                self.search_focus = true;
                cx.notify();
            }
            _ => {}
        }
    }

    fn save_editor(&mut self) {
        let Some(mut ed) = self.editor.take() else {
            return;
        };
        let title = ed.draft.title.trim().to_string();
        if title.is_empty() {
            self.editor = Some(ed);
            self.error = Some("请输入标题".to_string());
            return;
        }
        ed.draft.title = title;

        // Normalize TOTP fields: accept raw Base32 or a full otpauth:// URI.
        for f in &mut ed.draft.fields {
            if f.kind == FieldKind::Totp {
                let raw = f.value.trim().to_string();
                if raw.is_empty() {
                    f.value.clear();
                    continue;
                }
                match otpauth::resolve_totp_secret(&raw) {
                    Ok(secret) if totp::totp_at(&secret, 0).is_ok() => f.value = secret,
                    _ => {
                        self.editor = Some(ed);
                        self.error =
                            Some("TOTP 密钥无效：请填写 Base32 密钥或 otpauth:// 链接".to_string());
                        return;
                    }
                }
            }
        }

        let Some(vault) = self.vault.as_ref() else {
            self.editor = Some(ed);
            return;
        };
        let res = if ed.is_new {
            vault.insert(&mut ed.draft).map(|_| ())
        } else {
            vault.update(&ed.draft)
        };
        match res {
            Ok(()) => {
                let id = ed.draft.id;
                self.editor = None;
                self.error = None;
                self.reload();
                if let Some(id) = id
                    && self.items.iter().any(|i| i.id == Some(id))
                {
                    self.selected = Some(id);
                }
                self.notice = Some(("已保存".to_string(), Instant::now()));
            }
            Err(e) => {
                self.editor = Some(ed);
                self.error = Some(format!("保存失败：{e}"));
            }
        }
    }

    fn copy_value(&mut self, text: &str, label: &str, cx: &mut Context<AppView>) {
        cx.write_to_clipboard(ClipboardItem::new_string(text.to_string()));
        let _ = clipboard::copy_and_clear_after(text, 20);
        self.flash(format!("已复制{label}，20 秒后自动清空"), cx);
    }
}
