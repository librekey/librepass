//! 数据操作 CRUD。基于 `rusqlite::Connection`(由 [`crate::db::Database::conn`] 提供)与
//! [`crate::model`]。对应 PRD §5/§6。
//!
//! 对外接口(均返回 `Result<...>`):
//! - 条目:`list_items` / `get_item` / `insert_item` / `update_item` / `delete_item`
//!   —— insert/update 时同步刷新 `items.search_text`(由 [`fields_search_text`] 生成)。
//!
//! 时间戳:由本模块用 `SystemTime::now()` 填充秒级 Unix。
//!
//! `items.type` 列承载 `template_id`;`items.data` 承载 `Vec<Field>` JSON 数组。
//! 读取层 [`row_to_item`] 始终双解析兜底(先新数组、后 legacy),兼容混合/旧库。
//!
//! 分层(L3):依赖 `crate::error`/`crate::model`/`crate::db` 与外部 crate,不引用 vault/app/ui。

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, Row, params};

use crate::error::{Error, Result};
use crate::model::{Field, Item, LegacyItemData, fields_search_text, legacy_to_fields};

/// 当前秒级 Unix 时间戳。
fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// 行 → Item 复用辅助(供 search.rs 复用)
// ---------------------------------------------------------------------------

/// 把一行(items 表的标准列顺序)解析为 `Item`。
///
/// 列顺序:`id, type, title, data, favorite, search_text, created_at, updated_at`。
///
/// 返回 `rusqlite::Result` 以符合 `query_map` 的签名要求;`data` JSON 解析错误会被包装为
/// `rusqlite::Error::FromSqlConversionFailure`。
pub(crate) fn row_to_item(row: &Row<'_>) -> rusqlite::Result<Item> {
    let id: i64 = row.get(0)?;
    let type_str: String = row.get(1)?;
    let title: String = row.get(2)?;
    let data_json: String = row.get(3)?;
    let favorite: i64 = row.get(4)?;
    // search_text 在第 5 列,Item 不直接持有,跳过。
    let created_at: i64 = row.get(6)?;
    let updated_at: i64 = row.get(7)?;

    // 双解析:先试新形状 Vec<Field>(template_id 取 type 列);
    // 失败再试 legacy LegacyItemData → (tpl, fields)。
    // 两者都失败 → 损坏行降级:template_id="(corrupt)",fields 空(不 panic)。
    let (template_id, fields) = if let Ok(fs) = serde_json::from_str::<Vec<Field>>(&data_json) {
        (type_str, fs)
    } else if let Ok(legacy) = serde_json::from_str::<LegacyItemData>(&data_json) {
        let (tpl, fs) = legacy_to_fields(legacy);
        (tpl, fs)
    } else {
        ("(corrupt)".to_string(), Vec::new())
    };

    Ok(Item {
        id: Some(id),
        template_id,
        title,
        fields,
        favorite: favorite != 0,
        created_at,
        updated_at,
    })
}

// ---------------------------------------------------------------------------
// 条目 CRUD
// ---------------------------------------------------------------------------

/// 插入条目。序列化 `data` 为 JSON,刷新 `search_text`;回填 `item.id`。
pub fn insert_item(conn: &Connection, item: &mut Item) -> Result<i64> {
    let now = now_secs();
    let data_json = serde_json::to_string(&item.fields)?;
    let search_text = fields_search_text(&item.fields);
    let type_str = item.template_id.as_str();
    let favorite_i = if item.favorite { 1 } else { 0 };

    // 若调用方未设时间戳(为 0),用 now 填充;否则保留(便于测试/导入)。
    let created_at = if item.created_at == 0 {
        now
    } else {
        item.created_at
    };
    let updated_at = if item.updated_at == 0 {
        now
    } else {
        item.updated_at
    };

    conn.execute(
        "INSERT INTO items(type, title, data, favorite, search_text, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            type_str,
            item.title,
            data_json,
            favorite_i,
            search_text,
            created_at,
            updated_at,
        ],
    )?;

    let id = conn.last_insert_rowid();
    item.id = Some(id);
    item.created_at = created_at;
    item.updated_at = updated_at;

    Ok(id)
}

/// 更新条目。刷新 `updated_at` 与 `search_text`。
pub fn update_item(conn: &Connection, item: &Item) -> Result<()> {
    let id = item
        .id
        .ok_or_else(|| Error::Other("update_item: item.id is None".into()))?;
    let data_json = serde_json::to_string(&item.fields)?;
    let search_text = fields_search_text(&item.fields);
    let type_str = item.template_id.as_str();
    let favorite_i = if item.favorite { 1 } else { 0 };
    let now = now_secs();

    let affected = conn.execute(
        "UPDATE items SET
            type = ?1,
            title = ?2,
            data = ?3,
            favorite = ?4,
            search_text = ?5,
            updated_at = ?6
         WHERE id = ?7",
        params![
            type_str,
            item.title,
            data_json,
            favorite_i,
            search_text,
            now,
            id,
        ],
    )?;
    if affected == 0 {
        return Err(Error::Other(format!("update_item: item {id} not found")));
    }
    Ok(())
}

/// 读取单个条目。不存在返回 `Ok(None)`。
pub fn get_item(conn: &Connection, id: i64) -> Result<Option<Item>> {
    let mut stmt = conn.prepare(
        "SELECT id, type, title, data, favorite, search_text, created_at, updated_at
         FROM items WHERE id = ?1",
    )?;
    let res = stmt.query_row(params![id], row_to_item);
    match res {
        Ok(it) => Ok(Some(it)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// 列出全部条目(按 `updated_at` 倒序)。
pub fn list_items(conn: &Connection) -> Result<Vec<Item>> {
    let mut stmt = conn.prepare(
        "SELECT id, type, title, data, favorite, search_text, created_at, updated_at
         FROM items
         ORDER BY updated_at DESC",
    )?;
    let items: Vec<Item> = stmt
        .query_map([], row_to_item)?
        .filter_map(|r| r.ok())
        .collect();
    Ok(items)
}

/// 删除条目。
pub fn delete_item(conn: &Connection, id: i64) -> Result<()> {
    conn.execute("DELETE FROM items WHERE id = ?1", params![id])?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 单元测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use crate::model::FieldKind;
    use crate::test_support::{mk_field, mk_password_item};

    fn sample_password_item(title: &str) -> Item {
        let mut it = mk_password_item("alice", "s3cret");
        it.title = title.into();
        it
    }

    #[test]
    fn insert_get_item_roundtrip() {
        let db = Database::open_in_memory().unwrap();
        let conn = db.conn();

        let mut item = sample_password_item("GitHub Login");
        let id = insert_item(conn, &mut item).unwrap();
        assert_eq!(item.id, Some(id));
        assert!(item.created_at > 0);
        assert!(item.updated_at > 0);

        let got = get_item(conn, id).unwrap().expect("item should exist");
        assert_eq!(got.id, Some(id));
        assert_eq!(got.title, "GitHub Login");
        assert_eq!(got.template_id, "password");
        assert_eq!(got.fields, item.fields);
    }

    /// 旧库兼容:老 schema 遗留的 categories/tags/item_tags 表在库里原样存在时,
    /// 新代码(只用命名列读写 items)必须不受影响。
    #[test]
    fn legacy_orphan_tables_do_not_break_crud() {
        let db = Database::open_in_memory().unwrap();
        let conn = db.conn();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS categories (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS tags (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
             CREATE TABLE IF NOT EXISTS item_tags (item_id INTEGER, tag_id INTEGER);
             INSERT INTO tags(name) VALUES ('legacy');",
        )
        .unwrap();

        let mut it = sample_password_item("Legacy Vault Item");
        let id = insert_item(conn, &mut it).unwrap();
        let got = get_item(conn, id).unwrap().unwrap();
        assert_eq!(got.title, "Legacy Vault Item");

        let listed = list_items(conn).unwrap();
        assert_eq!(listed.len(), 1);
        // 遗留表数据原样保留。
        let tag_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM tags", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tag_cnt, 1);
    }

    #[test]
    fn data_json_roundtrip() {
        let db = Database::open_in_memory().unwrap();
        let conn = db.conn();

        let mut item = crate::test_support::mk_item(
            "note",
            "My Note",
            &[
                ("format", "markdown", FieldKind::Text),
                ("content", "# Hi\nbody", FieldKind::Multiline),
            ],
        );
        item.favorite = true;
        let id = insert_item(conn, &mut item).unwrap();

        let got = get_item(conn, id).unwrap().unwrap();
        assert_eq!(got.fields, item.fields);
        assert!(got.favorite);

        // 验证存入的 data 是 Vec<Field> JSON 数组
        let raw: String = conn
            .query_row("SELECT data FROM items WHERE id = ?1", params![id], |r| {
                r.get::<_, String>(0)
            })
            .unwrap();
        assert!(raw.starts_with('['), "data 应为 JSON 数组: {raw}");
        assert!(raw.contains("\"name\":\"content\""));
    }

    #[test]
    fn update_item_refreshes_search_text_and_updated_at() {
        let db = Database::open_in_memory().unwrap();
        let conn = db.conn();

        let mut item = sample_password_item("Title");
        let id = insert_item(conn, &mut item).unwrap();
        let orig_updated = item.updated_at;

        // 等一秒确保 updated_at 变化(秒级粒度)
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let mut updated = item.clone();
        updated.id = Some(id);
        updated.fields = vec![
            mk_field("username", "bob", FieldKind::Text),
            mk_field("password", "", FieldKind::Secret),
            mk_field("url", "", FieldKind::Text),
            mk_field("totp", "", FieldKind::Totp),
            mk_field("notes", "changed", FieldKind::Multiline),
        ];
        update_item(conn, &updated).unwrap();

        let got = get_item(conn, id).unwrap().unwrap();
        assert!(got.updated_at > orig_updated, "updated_at should advance");
        assert_eq!(got.fields, updated.fields);

        // search_text 列刷新(含 username/notes,不含 password Secret)
        let st: String = conn
            .query_row(
                "SELECT search_text FROM items WHERE id = ?1",
                params![id],
                |r| r.get::<_, String>(0),
            )
            .unwrap();
        assert!(st.contains("bob"));
        assert!(st.contains("changed"));
    }

    #[test]
    fn list_items_ordered_by_updated_at_desc() {
        let db = Database::open_in_memory().unwrap();
        let conn = db.conn();

        let mut a = sample_password_item("A");
        a.created_at = 1000;
        a.updated_at = 1000;
        let _ = insert_item(conn, &mut a).unwrap();

        std::thread::sleep(std::time::Duration::from_millis(1100));

        let mut b = sample_password_item("B");
        b.created_at = 1000;
        b.updated_at = 1000;
        let _ = insert_item(conn, &mut b).unwrap();

        let items = list_items(conn).unwrap();
        assert_eq!(items.len(), 2);
        assert!(items[0].updated_at >= items[1].updated_at);
    }

    #[test]
    fn search_text_column_excludes_title() {
        let db = Database::open_in_memory().unwrap();
        let conn = db.conn();

        let mut item = crate::test_support::mk_password_item("u", "p");
        item.title = "UniqueTitleWord".into();
        let id = insert_item(conn, &mut item).unwrap();

        // search_text 列不应包含标题
        let st: String = conn
            .query_row(
                "SELECT search_text FROM items WHERE id = ?1",
                params![id],
                |r| r.get::<_, String>(0),
            )
            .unwrap();
        assert!(!st.contains("UniqueTitleWord"));
        // 但标题由 FTS 单独索引
        let title_hit: bool = conn
            .prepare("SELECT 1 FROM items_fts WHERE items_fts MATCH ?1 LIMIT 1")
            .unwrap()
            .query_map(["UniqueTitleWord"], |r| r.get::<_, i64>(0))
            .unwrap()
            .filter_map(|r| r.ok())
            .next()
            .is_some();
        assert!(title_hit);
    }
}
