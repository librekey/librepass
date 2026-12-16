//! 搜索与过滤。对应 PRD §6。
//!
//! 对外接口:
//! - [`Filter`]:搜索过滤条件(query/item_type/favorite_only 的任意组合)。
//! - [`search`]:根据 `Filter` 执行查询,query 走 FTS5 `MATCH`,其余走 WHERE 组合,
//!   返回 `Vec<Item>`,按 `updated_at` 倒序。
//!
//! 行 → Item 解析复用 [`crate::store`] 的 `row_to_item`(单查询)。
//!
//! 分层(L3):依赖 `crate::error`/`crate::model`/`crate::db`/`crate::store` 与外部 crate,
//! 不引用 vault/app/ui。

use rusqlite::{Connection, types::Value};

use crate::error::Result;
use crate::model::Item;
use crate::store::row_to_item;

/// 搜索过滤条件。全部字段可组合;`Default` 表示「无任何过滤」。
#[derive(Debug, Clone, Default)]
pub struct Filter {
    /// FTS5 查询串(命中标题与 search_text)。`None` 或空串表示不做全文检索。
    pub query: Option<String>,
    /// 仅返回该模板 id(`items.type` 列)的条目。
    pub template_id: Option<String>,
    /// 仅返回收藏条目。
    pub favorite_only: bool,
}

/// 把 FTS5 原始用户输入转成相对安全的 MATCH 串:按空白分词,每个 token 加引号后 AND 拼接。
/// 避免 `*`/`:` 等 FTS 语法把用户输入当查询指令误解析。
fn sanitize_fts(raw: &str) -> String {
    raw.split_whitespace()
        .map(|tok| {
            // 用双引号包裹,内部双引号翻倍转义。
            let escaped = tok.replace('"', "\"\"");
            format!("\"{escaped}\"")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// 执行搜索。返回按 `updated_at` 倒序的条目列表。
///
/// - `query` 非空 → FTS5 `MATCH`(标题 + search_text)。
/// - 其余条件叠加为 WHERE 子句。
/// - 所有过滤为空且无 query 时返回全部条目。
pub fn search(conn: &Connection, f: &Filter) -> Result<Vec<Item>> {
    let mut sql = String::new();
    let mut where_clauses: Vec<String> = Vec::new();
    // 绑定参数:按 push 顺序。query/item_type/favorite。
    let mut bind_params: Vec<Value> = Vec::new();

    let query_trimmed = f.query.as_ref().map(|s| s.trim()).filter(|s| !s.is_empty());

    if let Some(q) = query_trimmed {
        sql.push_str(
            "SELECT i.id, i.type, i.title, i.data, i.favorite, i.search_text, i.created_at, i.updated_at
             FROM items_fts f JOIN items i ON i.id = f.rowid",
        );
        where_clauses.push("f.items_fts MATCH ?1".to_string());
        bind_params.push(Value::from(sanitize_fts(q)));
    } else {
        sql.push_str(
            "SELECT i.id, i.type, i.title, i.data, i.favorite, i.search_text, i.created_at, i.updated_at
             FROM items i",
        );
    }

    if let Some(tpl) = &f.template_id {
        where_clauses.push("i.type = ?".to_string());
        bind_params.push(Value::from(tpl.clone()));
    }

    if f.favorite_only {
        where_clauses.push("i.favorite = 1".to_string());
    }

    if !where_clauses.is_empty() {
        sql.push_str(" WHERE ");
        sql.push_str(&where_clauses.join(" AND "));
    }
    sql.push_str(" ORDER BY i.updated_at DESC");

    let mut stmt = conn.prepare(&sql)?;
    // rusqlite 需要 &[&dyn ToSql];从 Value 构造引用列表。
    let binds: Vec<&dyn rusqlite::ToSql> = bind_params
        .iter()
        .map(|v| v as &dyn rusqlite::ToSql)
        .collect();
    let items: Vec<Item> = stmt
        .query_map(binds.as_slice(), row_to_item)?
        .filter_map(|r| r.ok())
        .collect();
    Ok(items)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Database;
    use crate::model::{FieldKind, Item};
    use crate::store;
    use crate::test_support::mk_item;

    fn make_password(title: &str, body: &str, favorite: bool) -> Item {
        let mut it = mk_item(
            "password",
            title,
            &[
                ("username", "u", FieldKind::Text),
                ("password", "p", FieldKind::Secret),
                ("url", "https://x", FieldKind::Text),
                ("totp", body, FieldKind::Totp),
                ("notes", body, FieldKind::Multiline),
            ],
        );
        it.favorite = favorite;
        it
    }

    fn seed() -> Database {
        let db = Database::open_in_memory().unwrap();
        let conn = db.conn();

        let mut a = make_password("GitHub Login", "github myuser", true);
        store::insert_item(conn, &mut a).unwrap();

        let mut b = make_password("GitLab Notes", "gitlab secret", false);
        store::insert_item(conn, &mut b).unwrap();

        let mut c = mk_item(
            "note",
            "Personal Diary",
            &[
                ("format", "markdown", FieldKind::Text),
                ("content", "today was a good day", FieldKind::Multiline),
            ],
        );
        store::insert_item(conn, &mut c).unwrap();

        db
    }

    #[test]
    fn query_hit_and_miss() {
        let db = seed();
        let conn = db.conn();

        // 'github' 命中标题与 search_text
        let hits = search(
            conn,
            &Filter {
                query: Some("github".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(hits.len(), 1, "should match only GitHub item");
        assert_eq!(hits[0].title, "GitHub Login");

        // 不命中
        let miss = search(
            conn,
            &Filter {
                query: Some("zzznomatch".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(miss.is_empty());
    }

    #[test]
    fn query_empty_returns_all() {
        let db = seed();
        let conn = db.conn();
        let all = search(conn, &Filter::default()).unwrap();
        assert_eq!(all.len(), 3);
    }

    #[test]
    fn filter_by_template_id() {
        let db = seed();
        let conn = db.conn();
        let notes = search(
            conn,
            &Filter {
                template_id: Some("note".into()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].template_id, "note");
    }

    #[test]
    fn fts_does_not_match_secret_values() {
        // Secret 字段(password/totp 的实际值)不入 search_text,FTS 不应命中。
        let db = seed();
        let conn = db.conn();
        // "s3cret" 不是任何明文值;这里用 GitLab 的 notes 值 "gitlab secret"(Multiline,可搜)。
        // 关键回归:password 字段值 "p"(Secret)不应被 FTS 命中 —— 用一个只可能来自 Secret 的 token。
        let hits = search(
            conn,
            &Filter {
                query: Some("p".into()),
                ..Default::default()
            },
        )
        .unwrap();
        // "p" 是所有 password 条目的 Secret password 值 → 不应命中。
        assert!(hits.is_empty(), "Secret 值不应进入 FTS: {:?}", hits);
    }

    #[test]
    fn filter_favorite_only() {
        let db = seed();
        let conn = db.conn();
        let fav = search(
            conn,
            &Filter {
                favorite_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(fav.len(), 1);
        assert!(fav[0].favorite);
    }

    #[test]
    fn combined_filter() {
        let db = seed();
        let conn = db.conn();

        // query=github + favorite → 只剩 GitHub
        let res = search(
            conn,
            &Filter {
                query: Some("github".into()),
                favorite_only: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].title, "GitHub Login");
    }

    #[test]
    fn sanitize_fts_quotes_tokens() {
        assert_eq!(sanitize_fts("hello world"), "\"hello\" \"world\"");
        // 含双引号的 token 会被转义
        assert_eq!(sanitize_fts("a\"b"), "\"a\"\"b\"");
    }
}
