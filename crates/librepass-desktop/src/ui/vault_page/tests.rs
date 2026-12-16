//! Logic tests for the items vault page (labels, summaries, editor state
//! machine and on-disk persistence — no window/GPU required).

use super::labels::*;
use super::*;
use librepass_vault::model::Field;

use super::*;

fn sample_fields() -> Vec<Field> {
    vec![
        Field {
            name: "username".into(),
            value: "alice".into(),
            kind: FieldKind::Text,
            protected: false,
        },
        Field {
            name: "password".into(),
            value: "s3cret".into(),
            kind: FieldKind::Secret,
            protected: true,
        },
    ]
}

#[test]
fn labels_and_masking() {
    assert_eq!(template_label("password"), "密码");
    assert_eq!(template_label("custom"), "custom");
    assert_eq!(field_label("username"), "用户名");
    assert_eq!(field_label("custom_field"), "custom_field");
    assert_eq!(mask_secret("abc"), "●●●");
    assert_eq!(mask_secret("x").chars().count(), 1);
}

#[test]
fn summary_prefers_text_field_and_truncates() {
    let item = Item {
        id: Some(1),
        template_id: "password".into(),
        title: "T".into(),
        fields: sample_fields(),
        favorite: false,
        created_at: 0,
        updated_at: 0,
    };
    assert_eq!(item_summary(&item), "alice");
}

#[test]
fn client_filter_matches_title_text_and_template() {
    let mut a = Item {
        id: Some(1),
        template_id: "password".into(),
        title: "GitHub".into(),
        fields: sample_fields(),
        favorite: false,
        created_at: 0,
        updated_at: 0,
    };
    a.fields[1].value = "topsecret".into();
    let b = Item {
        id: Some(2),
        template_id: "note".into(),
        title: "Diary".into(),
        fields: vec![Field {
            name: "content".into(),
            value: "hello".into(),
            kind: FieldKind::Multiline,
            protected: false,
        }],
        favorite: false,
        created_at: 0,
        updated_at: 0,
    };
    let items = vec![a, b];
    assert_eq!(filter_items(&items, "github", None).len(), 1);
    assert_eq!(filter_items(&items, "HELLO", None).len(), 1);
    assert!(filter_items(&items, "topsecret", None).is_empty());
    assert_eq!(filter_items(&items, "", Some("note")).len(), 1);
}

fn unlocked_page(dir: &tempfile::TempDir) -> VaultPage {
    let path = dir.path().join("items.zkv");
    let kdf = librepass_vault::crypto::KdfParams {
        m_kib: 4_096,
        t_cost: 1,
        p_cost: 1,
    };
    let vault = Vault::create_with_params(&path, "pw", &kdf).unwrap();
    let mut page = VaultPage::new(path, None);
    page.vault = Some(vault);
    page.reload();
    page
}

#[test]
fn create_edit_totp_and_persist_through_page_logic() {
    let dir = tempfile::tempdir().unwrap();
    let mut page = unlocked_page(&dir);
    assert_eq!(page.item_count(), 0);

    // New password item via the editor state machine.
    let mut ed = EditorState::new_from_template("password");
    ed.draft.title = "GitHub Login".into();
    ed.draft.fields[0].value = "alice".into();
    ed.draft.fields[1].value = "s3cret".into();
    page.editor = Some(ed);
    page.save_editor();
    assert!(
        page.editor.is_none(),
        "editor should close after save: {:?}",
        page.error
    );
    assert_eq!(page.item_count(), 1);
    let saved = page.selected_item().unwrap();
    assert_eq!(saved.title, "GitHub Login");
    assert_eq!(saved.field_value("username"), Some("alice"));

    // Edit: an otpauth:// URI is normalized to the raw base32 secret.
    let mut item = saved.clone();
    item.fields[3].value =
        "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub".into();
    page.editor = Some(EditorState::from_item(item));
    page.save_editor();
    assert!(
        page.editor.is_none(),
        "editor should close: {:?}",
        page.error
    );
    let saved = page.selected_item().unwrap();
    assert_eq!(saved.totp_value(), Some("JBSWY3DPEHPK3PXP"));
    assert_eq!(totp::current_totp("JBSWY3DPEHPK3PXP").unwrap().len(), 6);

    // Invalid TOTP secret is rejected and the editor stays open.
    let mut bad = saved.clone();
    bad.fields[3].value = "not valid base32!!!".into();
    page.editor = Some(EditorState::from_item(bad));
    page.save_editor();
    assert!(page.editor.is_some());
    assert!(page.error.as_deref().unwrap_or("").contains("TOTP"));

    // A fresh session reading from disk sees the persisted item.
    let reopened = Vault::open(&page.path, "pw").unwrap();
    let items = reopened.list().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "GitHub Login");
    assert_eq!(items[0].totp_value(), Some("JBSWY3DPEHPK3PXP"));

    // Delete persists too.
    reopened.delete(items[0].id.unwrap()).unwrap();
    assert!(
        Vault::open(&page.path, "pw")
            .unwrap()
            .list()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn empty_title_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let mut page = unlocked_page(&dir);
    page.editor = Some(EditorState::new_from_template("note"));
    page.save_editor();
    assert!(page.editor.is_some());
    assert_eq!(page.item_count(), 0);
    assert!(page.error.as_deref().unwrap_or("").contains("标题"));
}
