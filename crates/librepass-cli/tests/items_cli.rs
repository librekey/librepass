#![cfg(feature = "items")]
//! End-to-end CLI flows for the encrypted items vault (`librepass items …`).

use std::path::Path;
use std::process::{Command, Output};

fn librepass(passphrase: &str) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_librepass"));
    cmd.env_remove("LIBREPASS_PIN")
        .env_remove("LIBREPASS_DATA_DIR")
        .env("LIBREPASS_PASSPHRASE", passphrase);
    cmd
}

fn run(dir: &Path, passphrase: &str, args: &[&str]) -> Output {
    librepass(passphrase)
        .arg("--data-dir")
        .arg(dir)
        .args(args)
        .output()
        .expect("spawn librepass")
}

fn ok(dir: &Path, passphrase: &str, args: &[&str]) -> String {
    let out = run(dir, passphrase, args);
    assert!(
        out.status.success(),
        "librepass {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn items_init_add_list_get_otp_export_import_remove() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let pw = "items-cli-passphrase";

    // Missing vault gives guidance, wrong passphrase fails cleanly.
    let out = run(dir, pw, &["items", "ls"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("items init"));

    ok(dir, pw, &["items", "init"]);
    // items.zkv lives next to vault.dat and is encrypted with the .zkv magic.
    let file = dir.join("items.zkv");
    let bytes = std::fs::read(&file).unwrap();
    assert_eq!(&bytes[..4], b"ZKV1");
    assert!(!bytes.windows(6).any(|w| w == b"GitHub"));

    let out = run(dir, "wrong-passphrase", &["items", "ls"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("bad passphrase"));

    // Add a password item with a generated password and TOTP (otpauth URI).
    ok(
        dir,
        pw,
        &[
            "items",
            "add",
            "--title",
            "GitHub",
            "--template",
            "password",
            "--set",
            "username=alice",
            "--set",
            "url=https://github.com",
            "--gen-password=16",
            "--otpauth",
            "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP",
        ],
    );
    ok(
        dir,
        pw,
        &[
            "items",
            "add",
            "--title",
            "Diary",
            "--template",
            "note",
            "--set",
            "content=hello world",
            "--favorite",
        ],
    );

    let ls = ok(dir, pw, &["items", "ls"]);
    assert!(ls.contains("[password] GitHub"), "{ls}");
    assert!(ls.contains("[note] Diary"), "{ls}");

    let json = ok(dir, pw, &["items", "ls", "--json"]);
    let items: serde_json::Value = serde_json::from_str(&json).unwrap();
    let arr = items.as_array().unwrap();
    assert_eq!(arr.len(), 2);
    let gh = arr.iter().find(|i| i["title"] == "GitHub").unwrap();
    let fields = gh["fields"].as_array().unwrap();
    let pw_field = fields.iter().find(|f| f["name"] == "password").unwrap();
    assert_eq!(pw_field["value"].as_str().unwrap().len(), 16);
    let totp_field = fields.iter().find(|f| f["name"] == "totp").unwrap();
    assert_eq!(totp_field["value"], "JBSWY3DPEHPK3PXP");

    // FTS query + template filter + favorites.
    let hit = ok(dir, pw, &["items", "ls", "-q", "github"]);
    assert!(hit.contains("GitHub") && !hit.contains("Diary"), "{hit}");
    let notes = ok(dir, pw, &["items", "ls", "-t", "note"]);
    assert!(
        notes.contains("Diary") && !notes.contains("GitHub"),
        "{notes}"
    );
    let favs = ok(dir, pw, &["items", "ls", "--favorite"]);
    assert!(favs.contains("Diary") && !favs.contains("GitHub"), "{favs}");
    // Secret values are not searchable.
    let secret = ok(dir, pw, &["items", "ls", "-q", "alice"]);
    assert!(secret.contains("GitHub"), "username is indexed");
    let pw_val = pw_field["value"].as_str().unwrap();
    let secret = ok(dir, pw, &["items", "ls", "-q", pw_val]);
    assert!(!secret.contains("GitHub"), "password must not be indexed");

    let gh_id = gh["id"].as_i64().unwrap().to_string();
    let user = ok(dir, pw, &["items", "get", &gh_id, "-f", "username"]);
    assert_eq!(user.trim(), "alice");
    // Each CLI call computes the TOTP code at its own start and codes rotate
    // every 30 s, so a rotation between `items otp` and `items get` makes the
    // two legitimately differ. Retry in the next window (which then starts
    // almost fresh); a real mismatch repeats in every window.
    let mut mismatch = None;
    for _ in 0..3 {
        let otp = ok(dir, pw, &["items", "otp", &gh_id]);
        let otp = otp.trim().to_string();
        assert_eq!(otp.len(), 6);
        assert!(otp.chars().all(|c| c.is_ascii_digit()));

        let pretty = ok(dir, pw, &["items", "get", &gh_id]);
        assert!(pretty.contains("••••••"), "{pretty}");
        mismatch = (!pretty.contains(&otp)).then_some((otp, pretty));
        if mismatch.is_none() {
            break;
        }
    }
    if let Some((otp, pretty)) = mismatch {
        panic!("`items get` does not show the current TOTP code {otp}:\n{pretty}");
    }

    // Export → import duplicates the items with new ids.
    let backup = dir.join("backup.json");
    ok(
        dir,
        pw,
        &["items", "export", "-o", backup.to_str().unwrap()],
    );
    assert!(
        std::fs::read_to_string(&backup)
            .unwrap()
            .contains("\"items\"")
    );
    ok(
        dir,
        pw,
        &["items", "import", "-i", backup.to_str().unwrap()],
    );
    let json = ok(dir, pw, &["items", "ls", "--json"]);
    let items: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
    assert_eq!(items.len(), 4);

    // Remove one item.
    ok(dir, pw, &["items", "rm", &gh_id]);
    let json = ok(dir, pw, &["items", "ls", "--json"]);
    let items: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
    assert_eq!(items.len(), 3);
    assert!(
        items
            .iter()
            .all(|i| i["id"].as_i64() != Some(gh_id.parse().unwrap()))
    );
}

#[test]
fn items_gen_and_add_validation() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let pw = "pass";

    let g = ok(dir, pw, &["items", "gen", "24"]);
    assert_eq!(g.trim().len(), 24);
    let g2 = ok(
        dir,
        pw,
        &["items", "gen", "24", "--no-symbols", "--no-ambiguous"],
    );
    let g2 = g2.trim();
    assert_eq!(g2.len(), 24);
    assert!(g2.chars().all(|c| c.is_ascii_alphanumeric()));
    assert!(!g2.chars().any(|c| "0Oo1lI5S2ZB8".contains(c)), "{g2}");

    ok(dir, pw, &["items", "init"]);
    let out = run(
        dir,
        pw,
        &["items", "add", "--title", "X", "--template", "nope"],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unknown template"));
    let out = run(
        dir,
        pw,
        &[
            "items",
            "add",
            "--title",
            "X",
            "--template",
            "note",
            "--gen-password",
        ],
    );
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--gen-password"));
}
