//! Pure display/summary helpers for the items vault page (no GPUI state).

use librepass_vault::model::{FieldKind, Item};

/// Chinese display label for a built-in template id.
pub fn template_label(id: &str) -> String {
    match id {
        "password" => "密码",
        "note" => "笔记",
        "card" => "卡片",
        "wifi" => "Wi-Fi",
        "bank" => "银行账户",
        "ssh" => "SSH 密钥",
        "identity" => "身份信息",
        "email" => "邮箱",
        other => other,
    }
    .to_string()
}

/// Chinese display label for a field name; unknown names fall back to the raw name.
pub fn field_label(name: &str) -> String {
    match name {
        "username" => "用户名",
        "password" => "密码",
        "url" => "网址",
        "totp" => "TOTP 验证码",
        "notes" => "备注",
        "format" => "格式",
        "content" => "内容",
        "holder" => "持卡人",
        "number" => "卡号",
        "expiry" => "有效期",
        "cvv" => "CVV",
        "bank" => "银行",
        "ssid" => "网络名称",
        "security" => "加密方式",
        "hidden" => "隐藏网络",
        "account" => "账号",
        "iban" => "IBAN",
        "swift" => "SWIFT",
        "pin" => "PIN",
        "host" => "主机",
        "user" => "用户",
        "private_key" => "私钥",
        "passphrase" => "口令",
        "public_key" => "公钥",
        "full_name" => "姓名",
        "email" => "邮箱",
        "phone" => "电话",
        "address" => "地址",
        "passport" => "证件号",
        "imap_server" => "IMAP 服务器",
        "smtp_server" => "SMTP 服务器",
        other => return other.to_string(),
    }
    .to_string()
}

/// Mask a secret for display (fixed-width bullets, capped).
pub fn mask_secret(value: &str) -> String {
    let n = value.chars().count().clamp(1, 12);
    "●".repeat(n)
}

/// First non-empty text-like field value, used as the list row summary.
pub fn item_summary(item: &Item) -> String {
    item.fields
        .iter()
        .find(|f| f.kind == FieldKind::Text && !f.value.trim().is_empty())
        .map(|f| {
            let v = f.value.trim();
            if v.chars().count() > 28 {
                let s: String = v.chars().take(27).collect();
                format!("{s}…")
            } else {
                v.to_string()
            }
        })
        .unwrap_or_default()
}

/// Case-insensitive client-side filter on title / text fields (used by tests as
/// a reference for what the backend FTS + filters should return).
#[cfg(test)]
pub(super) fn filter_items<'a>(
    items: &'a [Item],
    query: &str,
    template_id: Option<&str>,
) -> Vec<&'a Item> {
    let q = query.trim().to_lowercase();
    items
        .iter()
        .filter(|it| template_id.is_none_or(|t| it.template_id == t))
        .filter(|it| {
            q.is_empty()
                || it.title.to_lowercase().contains(&q)
                || it.fields.iter().any(|f| {
                    f.kind != FieldKind::Secret
                        && f.kind != FieldKind::Totp
                        && f.value.to_lowercase().contains(&q)
                })
        })
        .collect()
}

/// Stable numeric key for a template id (element ID stability).
pub(super) fn template_key(id: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in id.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}
