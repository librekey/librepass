//! Page-level rendering for the items vault: unlock card, unlocked
//! list + filter chips, and the modal overlay shell. The detail panel, modals
//! and editor live in the child modules.

use super::labels::*;
use super::*;

mod detail;
mod editor;
mod modals;

impl VaultPage {
    pub(crate) fn render_page(&self, cx: &mut Context<AppView>) -> Div {
        let body = if self.vault.is_none() {
            self.render_locked(cx)
        } else {
            self.render_unlocked(cx)
        };
        let mut page = div().flex().flex_row().flex_1().min_h(px(0.)).child(body);
        if let Some((msg, _)) = &self.notice {
            page = page.child(
                div()
                    .absolute()
                    .left(px(24.))
                    .bottom(px(24.))
                    .px(px(14.))
                    .py(px(9.))
                    .rounded(px(10.))
                    .bg(rgb(0x1d2b3a))
                    .border_1()
                    .border_color(rgb(0x2f4c63))
                    .text_sm()
                    .text_color(rgb(TEXT))
                    .child(msg.clone()),
            );
        }
        page
    }

    fn render_locked(&self, cx: &mut Context<AppView>) -> Div {
        let exists = self.path.exists();
        let masked = "●".repeat(self.unlock_input.chars().count());
        let shown = if self.unlock_input.is_empty() {
            "输入主口令".to_string()
        } else {
            format!("{masked}▏")
        };
        div()
            .flex_1()
            .flex()
            .items_center()
            .justify_center()
            .p(px(24.))
            .child(
                div()
                    .w(px(460.))
                    .flex()
                    .flex_col()
                    .gap(px(12.))
                    .p(px(24.))
                    .rounded(px(14.))
                    .bg(rgb(CARD))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT))
                            .child("保险箱"),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(MUTED))
                            .child(if exists {
                                "输入主口令解锁保险箱（与通行密钥保险库共用同一口令）。"
                            } else {
                                "还没有保险箱。输入主口令即可创建一个加密的条目保险箱，用于保存密码、笔记、卡片和 TOTP。"
                            }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(DIM))
                            .child(format!("文件：{}", self.path.display())),
                    )
                    .child(
                        div()
                            .id("vault-unlock-input")
                            .flex()
                            .items_center()
                            .h(px(38.))
                            .px(px(12.))
                            .rounded(px(8.))
                            .bg(rgb(BG))
                            .border_1()
                            .border_color(rgb(ACCENT))
                            .text_sm()
                            .text_color(if self.unlock_input.is_empty() {
                                rgb(DIM)
                            } else {
                                rgb(TEXT)
                            })
                            .cursor_pointer()
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                                    this.vault.unlock_focus = true;
                                    window.focus(&this.focus, cx);
                                    cx.notify();
                                }),
                            )
                            .child(shown),
                    )
                    .child(
                        div()
                            .id("vault-unlock-submit")
                            .flex()
                            .items_center()
                            .justify_center()
                            .h(px(36.))
                            .rounded(px(8.))
                            .bg(rgb(ACCENT))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x84dcff)))
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(0x06131d))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                                    let pw = std::mem::take(&mut this.vault.unlock_input);
                                    if pw.is_empty() {
                                        this.vault.error = Some("请输入口令".to_string());
                                        this.vault.unlock_input = pw;
                                    } else if !this.vault.open_or_create(&pw) {
                                        this.vault.unlock_input = pw;
                                    }
                                    window.focus(&this.focus, cx);
                                    cx.notify();
                                }),
                            )
                            .child(if exists { "解锁保险箱" } else { "创建保险箱" }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(DIM))
                            .child("Enter 提交 · Esc 清空"),
                    )
                    .when(self.error.is_some(), |d| {
                        d.child(
                            div()
                                .text_xs()
                                .text_color(rgb(ERR))
                                .child(self.error.clone().unwrap_or_default()),
                        )
                    }),
            )
    }

    fn render_unlocked(&self, cx: &mut Context<AppView>) -> Div {
        let mut center = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w(px(0.))
            .h_full()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap(px(10.))
                    .px(px(18.))
                    .pt(px(16.))
                    .pb(px(8.))
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT))
                            .child("保险箱"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                div()
                                    .id("vault-search-box")
                                    .w(px(190.))
                                    .h(px(32.))
                                    .px(px(10.))
                                    .flex()
                                    .items_center()
                                    .rounded(px(8.))
                                    .bg(rgb(CARD))
                                    .border_1()
                                    .border_color(if self.search_focus {
                                        rgb(ACCENT)
                                    } else {
                                        rgb(BORDER)
                                    })
                                    .cursor_pointer()
                                    .text_xs()
                                    .text_color(if self.search.is_empty() && !self.search_focus {
                                        rgb(DIM)
                                    } else {
                                        rgb(TEXT)
                                    })
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(
                                            |this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                                                this.vault.search_focus = true;
                                                window.focus(&this.focus, cx);
                                                cx.notify();
                                            },
                                        ),
                                    )
                                    .child(if self.search.is_empty() {
                                        if self.search_focus {
                                            "输入标题或内容…".to_string()
                                        } else {
                                            "搜索条目".to_string()
                                        }
                                    } else if self.search_focus {
                                        format!("{}▏", self.search)
                                    } else {
                                        self.search.clone()
                                    }),
                            )
                            .child(
                                div()
                                    .id("vault-new")
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .h(px(32.))
                                    .px(px(12.))
                                    .rounded(px(8.))
                                    .bg(rgb(ACCENT))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(0x84dcff)))
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(0x06131d))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(
                                            |this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                                                this.vault.picker_open = true;
                                                window.focus(&this.focus, cx);
                                                cx.notify();
                                            },
                                        ),
                                    )
                                    .child("＋ 新建"),
                            ),
                    ),
            )
            .child(self.render_filter_chips(cx));

        if let Some(err) = &self.error {
            center = center.child(
                div()
                    .mx(px(18.))
                    .mb(px(8.))
                    .px(px(10.))
                    .py(px(6.))
                    .rounded(px(8.))
                    .bg(rgb(0x241417))
                    .border_1()
                    .border_color(rgb(0x5a2a2e))
                    .text_xs()
                    .text_color(rgb(ERR))
                    .child(err.clone()),
            );
        }

        let list = if self.items.is_empty() {
            let msg = if self.search.is_empty() && self.template_filter.is_none() {
                "还没有条目"
            } else {
                "没有匹配的条目"
            };
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .p(px(24.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .items_center()
                        .gap(px(10.))
                        .p(px(28.))
                        .rounded(px(12.))
                        .bg(rgb(CARD))
                        .border_1()
                        .border_color(rgb(BORDER))
                        .child(
                            div()
                                .text_base()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(TEXT))
                                .child(msg),
                        )
                        .child(
                            div()
                                .text_sm()
                                .text_color(rgb(MUTED))
                                .max_w(px(340.))
                                .child("点击右上角“新建”，保存密码、笔记、卡片、Wi-Fi、SSH 密钥等条目；支持 TOTP 与一键生成强密码。"),
                        ),
                )
        } else {
            let mut rows = div().flex().flex_col().gap(px(8.)).p(px(18.));
            for item in &self.items {
                let Some(id) = item.id else { continue };
                let selected = self.selected == Some(id);
                let subtitle = format!("{}{}", template_label(&item.template_id), {
                    let s = item_summary(item);
                    if s.is_empty() {
                        String::new()
                    } else {
                        format!(" · {s}")
                    }
                });
                let title = if item.favorite {
                    format!("★ {}", item.title)
                } else {
                    item.title.clone()
                };
                rows = rows.child(
                    div()
                        .id(("vault-item", id as u64))
                        .flex()
                        .items_center()
                        .gap(px(12.))
                        .p(px(12.))
                        .rounded(px(10.))
                        .bg(rgb(if selected { CARD_SELECTED } else { CARD }))
                        .border_1()
                        .border_color(if selected { rgb(ACCENT) } else { rgb(BORDER) })
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(0x1a2331)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                                if this.vault.selected != Some(id) {
                                    this.vault.selected = Some(id);
                                    this.vault.reveal_selected = false;
                                }
                                this.vault.search_focus = false;
                                window.focus(&this.focus, cx);
                                cx.notify();
                            }),
                        )
                        .child(
                            div()
                                .w(px(34.))
                                .h(px(34.))
                                .rounded(px(17.))
                                .bg(rgb(0x1d3a4d))
                                .flex_none()
                                .flex()
                                .items_center()
                                .justify_center()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(ACCENT))
                                .child(site_initial(&item.title)),
                        )
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap(px(2.))
                                .min_w(px(0.))
                                .child(
                                    div()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(rgb(TEXT))
                                        .child(title),
                                )
                                .child(div().text_xs().text_color(rgb(MUTED)).child(subtitle)),
                        ),
                );
            }
            div().flex_1().min_h(px(0.)).child(
                div()
                    .id("vault-scroll")
                    .size_full()
                    .overflow_y_scrollbar()
                    .child(rows),
            )
        };

        div()
            .flex()
            .flex_row()
            .flex_1()
            .min_h(px(0.))
            .child(center.child(list))
            .child(self.render_detail(cx))
    }

    fn render_filter_chips(&self, cx: &mut Context<AppView>) -> Div {
        let mut chips = div()
            .flex()
            .flex_row()
            .gap(px(6.))
            .px(px(18.))
            .pb(px(10.))
            .flex_wrap();
        let all_active = self.template_filter.is_none();
        chips = chips.child(
            div()
                .id("vault-chip-all")
                .px(px(10.))
                .py(px(3.))
                .rounded(px(12.))
                .bg(rgb(if all_active { 0x162a38 } else { CARD }))
                .border_1()
                .border_color(if all_active { rgb(ACCENT) } else { rgb(BORDER) })
                .cursor_pointer()
                .text_xs()
                .text_color(if all_active { rgb(ACCENT) } else { rgb(MUTED) })
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                        this.vault.template_filter = None;
                        this.vault.reload();
                        cx.notify();
                    }),
                )
                .child("全部"),
        );
        for tpl in builtin_templates() {
            let id = tpl.id.clone();
            let active = self.template_filter.as_deref() == Some(id.as_str());
            chips = chips.child(
                div()
                    .id(("vault-chip", template_key(&id)))
                    .px(px(10.))
                    .py(px(3.))
                    .rounded(px(12.))
                    .bg(rgb(if active { 0x162a38 } else { CARD }))
                    .border_1()
                    .border_color(if active { rgb(ACCENT) } else { rgb(BORDER) })
                    .cursor_pointer()
                    .text_xs()
                    .text_color(if active { rgb(ACCENT) } else { rgb(MUTED) })
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                            this.vault.template_filter =
                                if this.vault.template_filter.as_deref() == Some(id.as_str()) {
                                    None
                                } else {
                                    Some(id.clone())
                                };
                            this.vault.reload();
                            cx.notify();
                        }),
                    )
                    .child(template_label(&tpl.id)),
            );
        }
        chips
    }

    fn overlay(card: Div) -> Div {
        div()
            .absolute()
            .top(px(0.))
            .left(px(0.))
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .bg(rgba(0x05080cd8))
            .child(card)
    }
}
