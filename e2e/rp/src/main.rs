//! End-to-end test relying party: the real `anycms-user` WebAuthn stack
//! (passkey enrolment, second-factor sign-in, passkey sign-in, discoverable
//! sign-in) in front of an in-memory SQLite database, plus the compiled React
//! test site from `e2e/web` served under `/app`.
//!
//! It is the "web side" of the LibrePass browser end-to-end test: Chrome talks
//! to this server while the authenticator is the LibrePass simulator exposed
//! as a virtual FIDO HID device.
//!
//! ```text
//! librepass-e2e-rp [--port 9087] [--web ../web/dist] [--user NAME:PASSWORD]...
//! ```
//!
//! * `--port`: listen port on 127.0.0.1. The RP origin is
//!   `http://localhost:<port>` — the page must be opened as `localhost`
//!   (WebAuthn needs a secure context, and the origin must match).
//! * `--web`: directory with the React build (defaults to `e2e/web/dist`
//!   relative to the manifest at build time).
//! * `--user NAME:PASSWORD`: extra account to seed, in addition to
//!   `admin / admin123`.
//!
//! The database is in memory, so a restart is a complete reset. A line
//! `RP_READY http://localhost:<port>` is printed on stdout once the server
//! listens.

use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use actix_web::{App, HttpRequest, HttpResponse, HttpServer, web};
use anycms_user::mfa_gate::MfaGate;
use anycms_user::middleware::{AuthSession, create_auth_middleware_with_whitelist};
use anycms_user::{
    AnycmsAuthSession, AuthFeatureFlags, AuthStores, MfaGateImpl, UserService, Webauthn,
    WebauthnConfig, configure_mfa_services, configure_user_services_with_mfa_login,
    set_auth_feature_flags,
};
use sea_orm::{ConnectOptions, Database};

/// Header carrying the session token (the same name the React app sends).
const TOKEN_HEADER: &str = "anycms-token";
/// Path prefix the React build is served from. The auth middleware matches
/// public paths by prefix, so the site must not live under `/`.
const APP_PREFIX: &str = "/app";

struct Args {
    port: u16,
    web: PathBuf,
    /// `(username, password)`; the first entry is created as the administrator.
    users: Vec<(String, String)>,
}

fn parse_args() -> anyhow::Result<Args> {
    let default_web = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../web/dist");
    let mut args = Args {
        port: 9087,
        web: default_web,
        users: vec![("admin".into(), "admin123".into())],
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--port" | "-p" => {
                args.port = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--port needs a value"))?
                    .parse()?
            }
            "--web" | "-w" => {
                args.web = PathBuf::from(
                    it.next()
                        .ok_or_else(|| anyhow::anyhow!("--web needs a value"))?,
                )
            }
            "--user" | "-u" => {
                let spec = it
                    .next()
                    .ok_or_else(|| anyhow::anyhow!("--user needs NAME:PASSWORD"))?;
                let (name, password) = spec
                    .split_once(':')
                    .ok_or_else(|| anyhow::anyhow!("--user expects NAME:PASSWORD, got {spec:?}"))?;
                anyhow::ensure!(
                    !name.is_empty() && !password.is_empty(),
                    "--user needs a non-empty NAME:PASSWORD"
                );
                args.users.push((name.to_string(), password.to_string()));
            }
            other => anyhow::bail!(
                "unknown argument {other:?}; usage: librepass-e2e-rp [--port N] [--web DIR] [--user NAME:PASSWORD]..."
            ),
        }
    }
    Ok(args)
}

fn mime_of(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()) {
        Some("html") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") | Some("map") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Serve `rel` from the build directory; unknown paths fall back to
/// `index.html` (single-page app). Only normal path components are accepted,
/// so the request can never escape the build directory.
fn serve(root: &Path, rel: &str) -> io::Result<HttpResponse> {
    let mut path = root.to_path_buf();
    for component in Path::new(rel).components() {
        match component {
            Component::Normal(part) => path.push(part),
            _ => return Ok(HttpResponse::NotFound().body("not found")),
        }
    }
    if !path.is_file() {
        path = root.join("index.html");
    }
    let body = std::fs::read(&path)?;
    Ok(HttpResponse::Ok().content_type(mime_of(&path)).body(body))
}

#[actix_web::get("/app")]
async fn app_root(web: web::Data<PathBuf>) -> io::Result<HttpResponse> {
    serve(&web, "index.html")
}

#[actix_web::get("/app/{tail:.*}")]
async fn app_files(req: HttpRequest, web: web::Data<PathBuf>) -> io::Result<HttpResponse> {
    let tail = req.match_info().query("tail").to_string();
    serve(&web, &tail)
}

#[actix_web::main]
async fn main() -> anyhow::Result<()> {
    let args = parse_args()?;
    anyhow::ensure!(
        args.web.join("index.html").is_file(),
        "no React build in {} — run `just e2e-web` (pnpm install && pnpm build in e2e/web) first",
        args.web.display()
    );
    // Plain text: the test keeps this output in a log file and quotes its tail
    // when a case fails.
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    // RP: the browser page origin is localhost, so the RP ID is localhost too.
    let rp_origin = format!("http://localhost:{}", args.port);
    let webauthn: Arc<Webauthn> = Arc::new(
        WebauthnConfig::new("localhost", rp_origin.clone())
            .rp_name("LibrePass e2e RP")
            .build()?,
    );
    // The passkey sign-in endpoints are behind a runtime switch (off by default).
    set_auth_feature_flags(AuthFeatureFlags {
        webauthn_login_enabled: true,
        ..AuthFeatureFlags::all_disabled()
    });

    // In-memory SQLite: every start is a fresh site with only the seeded accounts.
    let mut opt = ConnectOptions::new("sqlite::memory:".to_string());
    opt.sqlx_logging(false);
    let db = Database::connect(opt).await?;
    db.get_schema_registry("anycms_user_core").sync(&db).await?;
    db.get_schema_registry("anycms_auth_seaorm")
        .sync(&db)
        .await?;
    db.get_schema_registry("anycms_user_auth").sync(&db).await?;
    let db = Arc::new(db);

    let auth_stores = AuthStores::new(db.clone());
    let auth_session: Arc<dyn AuthSession> = Arc::new(AnycmsAuthSession::new(
        db.clone(),
        auth_stores.token_store.clone(),
        Duration::from_secs(7200),
    ));
    for (index, (name, password)) in args.users.iter().enumerate() {
        let service = UserService::new(db.clone());
        let email = format!("{name}@e2e.test");
        if index == 0 {
            service
                .initialize_admin(
                    name.clone(),
                    password.clone(),
                    Some(email),
                    Some("e2e 管理员".into()),
                )
                .await?;
        } else {
            service
                .create_user(
                    name.clone(),
                    password.clone(),
                    Some(email),
                    Some(name.clone()),
                    None,
                    None,
                )
                .await?;
        }
    }

    // Password sign-in turns into a WebAuthn second factor for users who bound one.
    let mfa_gate: Arc<dyn MfaGate> = Arc::new(
        MfaGateImpl::new(db.clone(), auth_session.clone()).with_webauthn(webauthn.clone()),
    );

    let db_data = web::Data::new(db.clone());
    let auth_data = web::Data::new(auth_session.clone());
    let webauthn_data = web::Data::new(webauthn.clone());
    let gate_data = web::Data::new(mfa_gate.clone());
    let web_data = web::Data::new(args.web.clone());

    // Everything the browser needs before or without a session.
    let public_paths: Vec<String> = ["/user/login", "/user/register", APP_PREFIX]
        .into_iter()
        .map(String::from)
        .collect();

    let bind = format!("127.0.0.1:{}", args.port);
    tracing::info!(
        "RP origin {rp_origin} · rp_id localhost · serving {} under {APP_PREFIX}",
        args.web.display()
    );
    let server = HttpServer::new(move || {
        App::new()
            .wrap(create_auth_middleware_with_whitelist(
                auth_stores.token_store.clone(),
                TOKEN_HEADER,
                Duration::from_secs(3600),
                public_paths.clone(),
            ))
            .app_data(db_data.clone())
            .app_data(auth_data.clone())
            .app_data(webauthn_data.clone())
            .app_data(gate_data.clone())
            .app_data(web_data.clone())
            // /user/login, /user/login/mfa, /user/login/webauthn/* (incl. discoverable) and /mfa/*
            .configure(|c| configure_user_services_with_mfa_login(c, "/user"))
            .configure(configure_mfa_services)
            .service(app_root)
            .service(app_files)
    })
    .bind(&bind)?;
    // Signal readiness to the test that spawned this process.
    println!("RP_READY {rp_origin}");
    server.run().await?;
    Ok(())
}
