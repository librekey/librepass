//! Item detail panel: masked/revealed fields, live TOTP countdown, copy,
//! favorite, edit and delete actions.

use super::*;

impl VaultPage {
    pub(super) fn render_detail(&self, cx: &mut Context<AppView>) -> Div {
        let mut panel = div()
            .w(px(360.))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(18.))
            .bg(rgb(SURFACE))
            .border_l(px(1.))
            .border_color(rgb(BORDER));
        let Some(item) = self.selected_item() else {
            return panel.child(
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .text_color(rgb(DIM))
                    .child("选择一个条目查看详情"),
            );
        };
        let item_id = item.id.unwrap_or_default();
        let favorite = item.favorite;

        let mut body = div()
            .id("vault-detail-scroll")
            .flex_1()
            .min_h(px(0.))
            .overflow_y_scrollbar()
            .flex()
            .flex_col()
            .gap(px(8.));
        body = body.child(
            div()
                .flex()
                .items_center()
                .gap(px(12.))
                .child(
                    div()
                        .w(px(42.))
                        .h(px(42.))
                        .rounded(px(21.))
                        .bg(rgb(0x1d3a4d))
                        .flex()
                        .items_center()
                        .justify_center()
                        .text_base()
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
                                .text_base()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(rgb(TEXT))
                                .child(item.title.clone()),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(rgb(MUTED))
                                .child(template_label(&item.template_id)),
                        ),
                ),
        );

        // Field cards.
        for (idx, field) in item.fields.iter().enumerate() {
            let kind = field.kind;
            let value = field.value.clone();
            let label = field_label(&field.name);
            let mut card = div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .p(px(10.))
                .rounded(px(8.))
                .bg(rgb(CARD))
                .border_1()
                .border_color(rgb(BORDER));

            let head = div()
                .flex()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(div().text_xs().text_color(rgb(MUTED)).child(label.clone()));
            let mut actions = div().flex().items_center().gap(px(6.));

            if kind == FieldKind::Totp {
                if value.trim().is_empty() {
                    actions = actions.child(div().text_xs().text_color(rgb(DIM)).child("未设置"));
                } else {
                    let code = totp::current_totp(&value).unwrap_or_else(|_| "------".to_string());
                    let remaining = 30 - (unix_now() % 30);
                    let copy_text = code.clone();
                    let copy_label = label.clone();
                    actions = actions.child(
                        div()
                            .id(("vault-copy", idx as u64))
                            .px(px(8.))
                            .py(px(2.))
                            .rounded(px(6.))
                            .bg(rgb(0x1a2433))
                            .border_1()
                            .border_color(rgb(0x2f3d52))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x243146)))
                            .text_xs()
                            .text_color(rgb(TEXT))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                    this.vault.copy_value(&copy_text, &copy_label, cx);
                                }),
                            )
                            .child("复制"),
                    );
                    card = card.child(head.child(actions)).child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.))
                            .child(
                                div()
                                    .text_xl()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(ACCENT))
                                    .child(format!(
                                        "{} {}",
                                        &code[..code.len().min(3)],
                                        &code[code.len().min(3)..]
                                    )),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(rgb(DIM))
                                    .child(format!("{remaining} 秒后刷新")),
                            ),
                    );
                    // Skip the generic value rendering below.
                    body = body.child(card);
                    continue;
                }
                card = card.child(head.child(actions));
                body = body.child(card);
                continue;
            }

            let shown = match kind {
                FieldKind::Secret => {
                    let reveal = self.reveal_selected;
                    let label_toggle = if reveal { "隐藏" } else { "显示" };
                    actions = actions.child(
                        div()
                            .id(("vault-reveal", idx as u64))
                            .px(px(8.))
                            .py(px(2.))
                            .rounded(px(6.))
                            .bg(rgb(0x1a2433))
                            .border_1()
                            .border_color(rgb(0x2f3d52))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x243146)))
                            .text_xs()
                            .text_color(rgb(TEXT))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(|this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                    this.vault.reveal_selected = !this.vault.reveal_selected;
                                    cx.notify();
                                }),
                            )
                            .child(label_toggle),
                    );
                    if reveal {
                        value.clone()
                    } else {
                        mask_secret(&value)
                    }
                }
                _ => value.clone(),
            };

            if !value.is_empty() {
                let copy_text = value.clone();
                let copy_label = label.clone();
                actions = actions.child(
                    div()
                        .id(("vault-copy", idx as u64))
                        .px(px(8.))
                        .py(px(2.))
                        .rounded(px(6.))
                        .bg(rgb(0x1a2433))
                        .border_1()
                        .border_color(rgb(0x2f3d52))
                        .cursor_pointer()
                        .hover(|s| s.bg(rgb(0x243146)))
                        .text_xs()
                        .text_color(rgb(TEXT))
                        .on_mouse_down(
                            MouseButton::Left,
                            cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                this.vault.copy_value(&copy_text, &copy_label, cx);
                            }),
                        )
                        .child("复制"),
                );
            }

            card = card.child(head.child(actions)).child(
                div()
                    .text_sm()
                    .text_color(if value.is_empty() {
                        rgb(DIM)
                    } else {
                        rgb(TEXT)
                    })
                    .child(if value.is_empty() {
                        "—".to_string()
                    } else {
                        shown
                    }),
            );
            body = body.child(card);
        }

        // Favorite / edit / delete actions.
        let fav_label = if favorite { "取消收藏" } else { "收藏" };
        panel = panel
            .child(body)
            .child(div().h(px(1.)).bg(rgb(BORDER)))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .gap(px(8.))
                    .child(
                        div()
                            .id("vault-fav")
                            .flex_1()
                            .flex()
                            .items_center()
                            .justify_center()
                            .h(px(32.))
                            .rounded(px(8.))
                            .border_1()
                            .border_color(rgb(0x2f3d52))
                            .bg(rgb(0x1a2433))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x243146)))
                            .text_xs()
                            .text_color(rgb(TEXT))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                    if let Some(vault) = this.vault.vault.as_ref() {
                                        match vault.set_favorite(item_id, !favorite) {
                                            Ok(()) => {
                                                this.vault.reload();
                                                this.vault.notice = Some((
                                                    if favorite {
                                                        "已取消收藏".to_string()
                                                    } else {
                                                        "已收藏".to_string()
                                                    },
                                                    Instant::now(),
                                                ));
                                            }
                                            Err(e) => {
                                                this.vault.error = Some(format!("操作失败：{e}"));
                                            }
                                        }
                                    }
                                    cx.notify();
                                }),
                            )
                            .child(fav_label),
                    )
                    .child(
                        div()
                            .id("vault-edit")
                            .flex_1()
                            .flex()
                            .items_center()
                            .justify_center()
                            .h(px(32.))
                            .rounded(px(8.))
                            .border_1()
                            .border_color(rgb(0x2f3d52))
                            .bg(rgb(0x1a2433))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x243146)))
                            .text_xs()
                            .text_color(rgb(TEXT))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener({
                                    let item = item.clone();
                                    move |this, _ev: &gpui_kit::MouseDownEvent, window, cx| {
                                        this.vault.editor =
                                            Some(EditorState::from_item(item.clone()));
                                        this.vault.editor_reveal = false;
                                        this.vault.search_focus = false;
                                        window.focus(&this.focus, cx);
                                        cx.notify();
                                    }
                                }),
                            )
                            .child("编辑"),
                    )
                    .child(
                        div()
                            .id("vault-delete")
                            .flex_1()
                            .flex()
                            .items_center()
                            .justify_center()
                            .h(px(32.))
                            .rounded(px(8.))
                            .border_1()
                            .border_color(rgb(0x5a2a2e))
                            .bg(rgb(0x241417))
                            .cursor_pointer()
                            .hover(|s| s.bg(rgb(0x351b1f)))
                            .text_xs()
                            .text_color(rgb(ERR))
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, _ev: &gpui_kit::MouseDownEvent, _w, cx| {
                                    this.vault.delete_target = Some(item_id);
                                    this.vault.search_focus = false;
                                    cx.notify();
                                }),
                            )
                            .child("删除"),
                    ),
            );
        panel
    }
}
