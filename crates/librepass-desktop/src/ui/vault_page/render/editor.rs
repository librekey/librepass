//! Item editor modal: title + template-driven field inputs, secret masking,
//! CSPRNG password generator and TOTP secret entry.

use super::*;

impl VaultPage {
    pub(super) fn render_editor(&self, ed: &EditorState, cx: &mut Context<AppView>) -> Div {
        let mut form = div()
            .id("vault-ed-form")
            .flex()
            .flex_col()
            .gap(px(8.))
            .max_h(px(460.))
            .overflow_y_scrollbar();

        // Title input.
        let title_focus = ed.focus == EditorFocus::Title;
        form = form.child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .child(div().text_xs().text_color(rgb(MUTED)).child("标题"))
                .child(
                    div()
                        .id("vault-ed-title")
                        .flex()
                        .items_center()
                        .h(px(34.))
                        .px(px(10.))
                        .rounded(px(8.))
                        .bg(rgb(BG))
                        .border_1()
                        .border_color(if title_focus {
                            rgb(ACCENT)
                        } else {
                            rgb(BORDER)
                        })
                        .cursor_pointer()
                        .text_sm()
                        .text_color(if ed.draft.title.is_empty() && !title_focus {
                            rgb(DIM)
                        } else {
                            rgb(TEXT)
                        })
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                                if let Some(ed) = this.vault.editor.as_mut() {
                                    ed.focus = EditorFocus::Title;
                                }
                                window.focus(&this.focus, cx);
                                cx.notify();
                            }),
                        )
                        .child(if ed.draft.title.is_empty() {
                            if title_focus {
                                "▏".to_string()
                            } else {
                                "输入标题".to_string()
                            }
                        } else if title_focus {
                            format!("{}▏", ed.draft.title)
                        } else {
                            ed.draft.title.clone()
                        }),
                ),
        );

        for (idx, field) in ed.draft.fields.iter().enumerate() {
            let focused = ed.focus == EditorFocus::Field(idx);
            let label = field_label(&field.name);
            let secret_like = matches!(field.kind, FieldKind::Secret | FieldKind::Totp);
            let masked = secret_like && !self.editor_reveal;
            let shown_value = if masked {
                "●".repeat(field.value.chars().count().min(24))
            } else {
                field.value.clone()
            };
            let mut head = div().flex().items_center().justify_between().child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child(if field.kind == FieldKind::Totp {
                        format!("{label}（Base32 或 otpauth:// 链接）")
                    } else {
                        label.clone()
                    }),
            );
            let mut tools = div().flex().items_center().gap(px(6.)).child(
                div()
                    .id(("vault-ed-reveal", idx as u64))
                    .px(px(7.))
                    .py(px(1.))
                    .rounded(px(6.))
                    .bg(rgb(0x1a2433))
                    .border_1()
                    .border_color(rgb(0x2f3d52))
                    .cursor_pointer()
                    .hover(|s| s.bg(rgb(0x243146)))
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                            this.vault.editor_reveal = !this.vault.editor_reveal;
                            cx.notify();
                        }),
                    )
                    .child(if self.editor_reveal {
                        "隐藏"
                    } else {
                        "显示"
                    }),
            );
            if field.kind == FieldKind::Secret {
                tools = tools.child(
                    div()
                        .id(("vault-ed-gen", idx as u64))
                        .px(px(7.))
                        .py(px(1.))
                        .rounded(px(6.))
                        .bg(rgb(0x1a2433))
                        .border_1()
                        .border_color(rgb(0x2f3d52))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(0x243146)))
                        .text_xs()
                        .text_color(rgb(ACCENT))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                if let Ok(pw) = password::generate_password(20, true, true)
                                    && let Some(ed) = this.vault.editor.as_mut()
                                    && let Some(f) = ed.draft.fields.get_mut(idx)
                                {
                                    f.value = pw;
                                    this.vault.editor_reveal = true;
                                }
                                cx.notify();
                            }),
                        )
                        .child("生成 20 位"),
                );
            }
            head = head.child(tools);

            let placeholder = if ed.draft.fields[idx].value.is_empty() {
                if focused {
                    "▏".to_string()
                } else {
                    format!("输入{label}")
                }
            } else if focused {
                format!("{shown_value}▏")
            } else {
                shown_value
            };
            form = form.child(
                div().flex().flex_col().gap(px(4.)).child(head).child(
                    div()
                        .id(("vault-ed-field", idx as u64))
                        .flex()
                        .items_center()
                        .h(px(32.))
                        .px(px(10.))
                        .rounded(px(8.))
                        .bg(rgb(BG))
                        .border_1()
                        .border_color(if focused { rgb(ACCENT) } else { rgb(BORDER) })
                        .cursor_pointer()
                        .text_sm()
                        .text_color(if ed.draft.fields[idx].value.is_empty() && !focused {
                            rgb(DIM)
                        } else {
                            rgb(TEXT)
                        })
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                                if let Some(ed) = this.vault.editor.as_mut() {
                                    ed.focus = EditorFocus::Field(idx);
                                }
                                window.focus(&this.focus, cx);
                                cx.notify();
                            }),
                        )
                        .child(placeholder),
                ),
            );
        }

        let heading = if ed.is_new {
            format!("新建条目 · {}", template_label(&ed.draft.template_id))
        } else {
            format!("编辑条目 · {}", template_label(&ed.draft.template_id))
        };

        div()
            .w(px(560.))
            .flex()
            .flex_col()
            .gap(px(12.))
            .p(px(20.))
            .rounded(px(14.))
            .bg(rgb(CARD))
            .border_1()
            .border_color(rgb(0x2a5d7a))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT))
                            .child(heading),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(DIM))
                            .child(template_display_name(&ed.draft.template_id)),
                    ),
            )
            .child(form)
            .when(self.error.is_some(), |d| {
                d.child(
                    div()
                        .text_xs()
                        .text_color(rgb(ERR))
                        .child(self.error.clone().unwrap_or_default()),
                )
            })
            .child(div().h(px(1.)).bg(rgb(BORDER)))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .justify_end()
                    .gap(px(10.))
                    .child(
                        div()
                            .id("vault-ed-cancel")
                            .flex()
                            .items_center()
                            .justify_center()
                            .h(px(34.))
                            .px(px(16.))
                            .rounded(px(8.))
                            .border_1()
                            .border_color(rgb(0x2f3d52))
                            .bg(rgb(0x1a2433))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x243146)))
                            .text_sm()
                            .text_color(rgb(TEXT))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                    this.vault.editor = None;
                                    this.vault.error = None;
                                    cx.notify();
                                }),
                            )
                            .child("取消"),
                    )
                    .child(
                        div()
                            .id("vault-ed-save")
                            .flex()
                            .items_center()
                            .justify_center()
                            .h(px(34.))
                            .px(px(20.))
                            .rounded(px(8.))
                            .bg(rgb(ACCENT))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x84dcff)))
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(0x06131d))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                    this.vault.save_editor();
                                    cx.notify();
                                }),
                            )
                            .child("保存"),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child("Tab 切换输入框 · Enter 保存 · Esc 取消"),
            )
    }
}
