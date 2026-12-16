//! Vault modals: delete confirmation and the template picker. The editor lives
//! in `super::editor`.

use super::*;

impl VaultPage {
    pub(crate) fn render_modal(&self, cx: &mut Context<AppView>) -> Option<Div> {
        if let Some(target) = self.delete_target {
            let title = self
                .selected_item()
                .filter(|i| i.id == Some(target))
                .map(|i| i.title)
                .unwrap_or_else(|| "此条目".to_string());
            return Some(Self::overlay(
                div()
                    .w(px(420.))
                    .flex()
                    .flex_col()
                    .gap(px(12.))
                    .p(px(20.))
                    .rounded(px(14.))
                    .bg(rgb(CARD))
                    .border_1()
                    .border_color(rgb(0x5a2a2e))
                    .child(
                        div()
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT))
                            .child("删除条目？"),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(MUTED))
                            .child(format!("“{title}”将被永久删除，且无法恢复。")),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_row()
                            .justify_end()
                            .gap(px(10.))
                            .child(
                                div()
                                    .id("vault-del-cancel")
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .h(px(36.))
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
                                        cx.listener(
                                            |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                                this.vault.delete_target = None;
                                                cx.notify();
                                            },
                                        ),
                                    )
                                    .child("取消"),
                            )
                            .child(
                                div()
                                    .id("vault-del-confirm")
                                    .flex()
                                    .items_center()
                                    .justify_center()
                                    .h(px(36.))
                                    .px(px(18.))
                                    .rounded(px(8.))
                                    .bg(rgb(ERR))
                                    .cursor_pointer()
                                    .hover(|s| s.bg(rgb(0xff8585)))
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(0x1b0808))
                                    .on_mouse_down(
                                        MouseButton::Left,
                                        cx.listener(
                                            move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                                this.vault.delete_target = None;
                                                if let Some(vault) = this.vault.vault.as_ref() {
                                                    match vault.delete(target) {
                                                        Ok(()) => {
                                                            if this.vault.selected == Some(target) {
                                                                this.vault.selected = None;
                                                            }
                                                            this.vault.reload();
                                                            this.vault.notice = Some((
                                                                "条目已删除".to_string(),
                                                                Instant::now(),
                                                            ));
                                                        }
                                                        Err(e) => {
                                                            this.vault.error =
                                                                Some(format!("删除失败：{e}"));
                                                        }
                                                    }
                                                }
                                                cx.notify();
                                            },
                                        ),
                                    )
                                    .child("删除"),
                            ),
                    ),
            ));
        }

        if let Some(ed) = &self.editor {
            return Some(Self::overlay(self.render_editor(ed, cx)));
        }

        if self.picker_open {
            let mut grid = div().flex().flex_row().flex_wrap().gap(px(8.));
            for tpl in builtin_templates() {
                let id = tpl.id.clone();
                grid = grid.child(
                    div()
                        .id(("vault-pick", template_key(&id)))
                        .w(px(140.))
                        .flex()
                        .flex_col()
                        .gap(px(3.))
                        .p(px(12.))
                        .rounded(px(10.))
                        .bg(rgb(0x1a2433))
                        .border_1()
                        .border_color(rgb(0x2f3d52))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(0x243146)))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                                this.vault.editor = Some(EditorState::new_from_template(&id));
                                this.vault.editor_reveal = false;
                                this.vault.picker_open = false;
                                window.focus(&this.focus, cx);
                                cx.notify();
                            }),
                        )
                        .child(
                            div()
                                .text_sm()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(TEXT))
                                .child(template_label(&tpl.id)),
                        )
                        .child(
                            div().text_xs().text_color(rgb(DIM)).child(
                                tpl.fields
                                    .iter()
                                    .map(|f| field_label(&f.name))
                                    .collect::<Vec<_>>()
                                    .join(" · "),
                            ),
                        ),
                );
            }
            return Some(Self::overlay(
                div()
                    .w(px(640.))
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
                            .text_lg()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(rgb(TEXT))
                            .child("新建条目 · 选择模板"),
                    )
                    .child(grid)
                    .child(
                        div().flex().flex_row().justify_end().child(
                            div()
                                .id("vault-pick-cancel")
                                .flex()
                                .items_center()
                                .justify_center()
                                .h(px(32.))
                                .px(px(14.))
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
                                        this.vault.picker_open = false;
                                        cx.notify();
                                    }),
                                )
                                .child("取消"),
                        ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(DIM))
                            .child("Esc 取消 · 列表页按 n 快速新建"),
                    ),
            ));
        }
        None
    }
}
