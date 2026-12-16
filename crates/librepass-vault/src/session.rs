//! High-level session handle: unlock once, mutate items, save atomically.
//!
//! [`Vault`] bundles the decrypted in-memory [`Database`] with the derived
//! [`MasterKey`], KDF parameters and salt so mutations can re-encrypt the
//! whole database with a fresh nonce **without** re-running Argon2id.

use std::path::{Path, PathBuf};

use crate::crypto::{self, KdfParams, MasterKey};
use crate::db::Database;
use crate::error::{Error, Result};
use crate::model::{Field, Item, LegacyItemData, legacy_to_fields};
use crate::search::{self, Filter};
use crate::{store, vault};

/// Result counters for [`Vault::import_items`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImportResult {
    pub ok: usize,
    pub fail: usize,
}

/// An unlocked item vault (`.zkv` file) held in memory.
pub struct Vault {
    path: PathBuf,
    db: Database,
    key: MasterKey,
    kdf: KdfParams,
    salt: [u8; 16],
}

impl Vault {
    /// Whether a `.zkv` file exists at `path`.
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    /// Create a new empty vault file with the default Argon2id parameters.
    pub fn create(path: impl Into<PathBuf>, passphrase: &str) -> Result<Self> {
        Self::create_with_params(path, passphrase, &KdfParams::default())
    }

    /// Create a new empty vault file with explicit KDF parameters.
    pub fn create_with_params(
        path: impl Into<PathBuf>,
        passphrase: &str,
        kdf: &KdfParams,
    ) -> Result<Self> {
        let path = path.into();
        let db = Database::open_in_memory()?;
        let salt = crypto::gen_salt();
        let key = crypto::derive_key(passphrase.as_bytes(), &salt, kdf)?;
        let v = Self {
            path,
            db,
            key,
            kdf: *kdf,
            salt,
        };
        v.save()?;
        Ok(v)
    }

    /// Unlock an existing `.zkv` vault (Argon2id parameters come from the file header).
    pub fn open(path: impl AsRef<Path>, passphrase: &str) -> Result<Self> {
        Self::from_unlocked(path.as_ref().to_path_buf(), passphrase)
    }

    fn from_unlocked(path: PathBuf, passphrase: &str) -> Result<Self> {
        let (db, key, kdf, salt) = vault::unlock_full(&path, passphrase)?;
        Ok(Self {
            path,
            db,
            key,
            kdf,
            salt,
        })
    }

    /// Path of the backing `.zkv` file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Re-encrypt the in-memory database with a fresh nonce and atomically
    /// replace the `.zkv` file (reusing the cached key — no Argon2id).
    pub fn save(&self) -> Result<()> {
        vault::save_with_key(&self.path, &self.key, &self.kdf, self.salt, &self.db)
    }

    /// Change the master passphrase: verify the current one, derive a new key
    /// from a fresh salt and re-encrypt the database.
    pub fn change_passphrase(&mut self, old_passphrase: &str, new_passphrase: &str) -> Result<()> {
        vault::change_passphrase(&self.path, old_passphrase, new_passphrase)?;
        let (db, key, kdf, salt) = vault::unlock_full(&self.path, new_passphrase)?;
        self.db = db;
        self.key = key;
        self.kdf = kdf;
        self.salt = salt;
        Ok(())
    }

    // ---- item operations --------------------------------------------------

    /// Search/filter items (empty filter = all items, newest updated first).
    pub fn items(&self, filter: &Filter) -> Result<Vec<Item>> {
        search::search(self.db.conn(), filter)
    }

    /// All items ordered by `updated_at` descending.
    pub fn list(&self) -> Result<Vec<Item>> {
        store::list_items(self.db.conn())
    }

    /// Get one item by id.
    pub fn get(&self, id: i64) -> Result<Option<Item>> {
        store::get_item(self.db.conn(), id)
    }

    /// Insert a new item (fills `item.id` / timestamps) and persist the vault.
    pub fn insert(&self, item: &mut Item) -> Result<i64> {
        let id = store::insert_item(self.db.conn(), item)?;
        self.save()?;
        Ok(id)
    }

    /// Update an existing item and persist the vault.
    pub fn update(&self, item: &Item) -> Result<()> {
        store::update_item(self.db.conn(), item)?;
        self.save()
    }

    /// Delete an item and persist the vault.
    pub fn delete(&self, id: i64) -> Result<()> {
        store::delete_item(self.db.conn(), id)?;
        self.save()
    }

    /// Toggle/set the favorite flag and persist the vault.
    pub fn set_favorite(&self, id: i64, favorite: bool) -> Result<()> {
        let mut item = self
            .get(id)?
            .ok_or_else(|| Error::Other(format!("item {id} not found")))?;
        item.favorite = favorite;
        self.update(&item)
    }

    // ---- backup -----------------------------------------------------------

    /// Serialize all items as a JSON backup envelope `{"items":[...]}`.
    pub fn export_json(&self) -> Result<String> {
        #[derive(serde::Serialize)]
        struct BackupEnvelope {
            items: Vec<Item>,
        }
        Ok(serde_json::to_string(&BackupEnvelope {
            items: self.list()?,
        })?)
    }

    /// Import items from a JSON backup (envelope, plain array of `Item`, or
    /// legacy zkv rows). Always creates new ids; returns `(imported, failed)`.
    pub fn import_json(&self, json: &str) -> Result<ImportResult> {
        let items = parse_backup_json(json)?;
        let mut res = ImportResult::default();
        for mut item in items {
            item.id = None;
            match store::insert_item(self.db.conn(), &mut item) {
                Ok(_) => res.ok += 1,
                Err(_) => res.fail += 1,
            }
        }
        if res.ok > 0 {
            self.save()?;
        }
        Ok(res)
    }
}

fn parse_backup_json(s: &str) -> Result<Vec<Item>> {
    #[derive(serde::Deserialize)]
    struct BackupEnvelope {
        items: Vec<Item>,
    }
    if let Ok(env) = serde_json::from_str::<BackupEnvelope>(s) {
        return Ok(env.items);
    }
    match serde_json::from_str::<Vec<Item>>(s) {
        Ok(v) => Ok(v),
        Err(new_err) => {
            #[derive(serde::Deserialize)]
            struct LegacyItem {
                id: Option<i64>,
                #[serde(alias = "item_type", alias = "type")]
                template_id: Option<String>,
                title: String,
                #[serde(default)]
                favorite: bool,
                created_at: i64,
                updated_at: i64,
                #[serde(flatten)]
                extra: serde_json::Value,
            }
            if let Ok(arr) = serde_json::from_str::<Vec<LegacyItem>>(s) {
                let mut out = Vec::new();
                for li in arr {
                    let (tpl, fields) = if let Some(data) = li.extra.get("data") {
                        if let Ok(legacy) = serde_json::from_value::<LegacyItemData>(data.clone()) {
                            legacy_to_fields(legacy)
                        } else if let Ok(fs) = serde_json::from_value::<Vec<Field>>(data.clone()) {
                            (
                                li.template_id.clone().unwrap_or_else(|| "password".into()),
                                fs,
                            )
                        } else {
                            (
                                li.template_id.clone().unwrap_or_else(|| "password".into()),
                                Vec::new(),
                            )
                        }
                    } else {
                        (
                            li.template_id.clone().unwrap_or_else(|| "password".into()),
                            Vec::new(),
                        )
                    };
                    out.push(Item {
                        id: li.id,
                        template_id: tpl,
                        title: li.title,
                        fields,
                        favorite: li.favorite,
                        created_at: li.created_at,
                        updated_at: li.updated_at,
                    });
                }
                Ok(out)
            } else {
                Err(new_err.into())
            }
        }
    }
}
