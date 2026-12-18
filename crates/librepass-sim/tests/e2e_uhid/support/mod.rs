//! Shared plumbing of the browser end-to-end test: the relying-party server,
//! the simulator exposed as a virtual FIDO HID device, Chrome, and the glue
//! that drives a page action through both of them.
//!
//! ```text
//!  Chrome ══ DevTools pipe ══ test ══ keypad ══ Sim ──/dev/uhid──▶ kernel
//!    ║                           ▲                                ║ hidraw
//!    ╚══ HTTP (React app + anycms-user) ══▶ RP server              ║
//!    ▲                                                                 ║
//!    ╚═════════ CTAP2 over the virtual FIDO HID device ═══════════════╝
//! ```

pub mod chrome;
pub mod device;

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use librepass_sim::board::ScreenState;
use librepass_sim::sim::{RuntimeEvent, Sim, SimConfig};
use serde_json::Value;

pub use device::Touch;

/// Root of the LibrePass checkout (this crate lives in `crates/librepass-sim`).
fn from_repo(parts: &[&str]) -> PathBuf {
    let mut path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for part in parts {
        path.push(part);
    }
    path
}

/// A path given by an environment override, or built from the checkout root.
fn override_or(env_var: &str, parts: &[&str]) -> PathBuf {
    std::env::var_os(env_var).map_or_else(|| from_repo(parts), PathBuf::from)
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind a loopback port")
        .local_addr()
        .expect("local address")
        .port()
}

/// Send `GET path` and return the HTTP status line, if a server answered.
fn http_status_line(port: u16, path: &str, timeout: Duration) -> Option<String> {
    let address: std::net::SocketAddr =
        format!("127.0.0.1:{port}").parse().expect("socket address");
    let mut stream = TcpStream::connect_timeout(&address, timeout).ok()?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut buffer = [0u8; 256];
    let n = stream.read(&mut buffer).ok()?;
    String::from_utf8_lossy(&buffer[..n])
        .lines()
        .next()
        .map(str::to_string)
}

/// The anycms-user checkout that provides the relying party: its
/// `anycms-user` crate has the `webauthn_e2e` example this test runs as the
/// web side. `LIBREPASS_E2E_ANYCMS_USER`, else the checkout next to the
/// LibreKey workspace.
fn anycms_user_root() -> PathBuf {
    override_or(
        "LIBREPASS_E2E_ANYCMS_USER",
        &["..", "..", "anycms-rs", "anycms-user"],
    )
}

/// The anycms-user example that plays the relying party.
const RP_EXAMPLE: &str = "webauthn_e2e";

/// The built relying party: `LIBREPASS_E2E_RP`; else the debug or release
/// build of the `webauthn_e2e` example in the anycms-user checkout; else the
/// copy that `just e2e-rp` keeps under this repository's `target/e2e`.
///
/// The copy covers a gap in the first two: cargo removes a binary before it
/// links its replacement, so while something else rebuilds the example (an
/// IDE running clippy on anycms-user, say) the file is briefly missing.
fn rp_binary() -> Result<PathBuf, String> {
    let built = ["debug", "release"].iter().map(|profile| {
        anycms_user_root()
            .join("target")
            .join(profile)
            .join("examples")
            .join(RP_EXAMPLE)
    });
    let copy = from_repo(&["target", "e2e", RP_EXAMPLE]);
    let candidates = match std::env::var_os("LIBREPASS_E2E_RP") {
        Some(custom) => vec![PathBuf::from(custom)],
        None => built.chain([copy.clone()]).collect(),
    };
    candidates
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| {
            format!(
                "the anycms-user example `{RP_EXAMPLE}` is not built (looked under {} and {}); \
                 run `just e2e`",
                anycms_user_root().display(),
                copy.display()
            )
        })
}

/// The compiled React test site: `LIBREPASS_E2E_WEB`, else `e2e/web/dist`.
fn web_dist() -> Result<PathBuf, String> {
    let path = override_or("LIBREPASS_E2E_WEB", &["e2e", "web", "dist"]);
    if !path.join("index.html").is_file() {
        return Err(format!(
            "the React test site is not built ({}); run `just e2e-web`",
            path.display()
        ));
    }
    Ok(path)
}

/// Fail fast with one message naming what is missing.
fn prerequisites() -> Result<(), String> {
    let mut missing = Vec::new();
    if let Err(e) = chrome::chrome_binary() {
        missing.push(e);
    }
    if let Err(e) = rp_binary() {
        missing.push(e);
    }
    if let Err(e) = web_dist() {
        missing.push(e);
    }
    if let Err(e) = OpenOptions::new().read(true).write(true).open("/dev/uhid") {
        missing.push(format!(
            "cannot open /dev/uhid ({e}); install the udev rule with `just udev-install` or run as root"
        ));
    }
    if chrome::which("xdotool").is_none() {
        missing.push(
            "xdotool is not installed (it presses Escape and clicks \"Continue\" in Chrome's \
             own dialogs)"
                .into(),
        );
    }
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing.join("\n  "))
    }
}

/// The relying-party server process.
pub struct RpServer {
    child: Child,
    pub port: u16,
    log: PathBuf,
}

impl RpServer {
    fn start(artifacts: &Path) -> Result<Self, String> {
        let port = free_port();
        let log = artifacts.join("rp.log");
        let child = Command::new(rp_binary()?)
            .arg("--port")
            .arg(port.to_string())
            .arg("--web")
            .arg(web_dist()?)
            .stdin(Stdio::null())
            .stdout(File::create(&log).map_err(|e| e.to_string())?)
            .stderr(File::create(&log).map_err(|e| e.to_string())?)
            .spawn()
            .map_err(|e| format!("cannot start the RP server: {e}"))?;
        let mut server = Self { child, port, log };
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if http_status_line(port, "/app/", left.min(Duration::from_secs(2)))
                .is_some_and(|line| line.contains(" 200 "))
            {
                return Ok(server);
            }
            if let Some(status) = server.child.try_wait().map_err(|e| e.to_string())? {
                return Err(format!(
                    "the RP server exited with {status}\n{}",
                    server.log_tail()
                ));
            }
            if left.is_zero() {
                return Err(format!(
                    "the RP server did not answer on port {port} within 60 s\n{}",
                    server.log_tail()
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// `http://localhost:<port>`: the origin the page must be opened with.
    pub fn origin(&self) -> String {
        format!("http://localhost:{}", self.port)
    }

    fn log_tail(&self) -> String {
        std::fs::read_to_string(&self.log)
            .map(|text| {
                let lines: Vec<&str> = text.lines().collect();
                lines[lines.len().saturating_sub(25)..].join("\n")
            })
            .unwrap_or_default()
    }
}

impl Drop for RpServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn hidraw_nodes() -> BTreeSet<PathBuf> {
    let Ok(entries) = std::fs::read_dir("/dev") else {
        return BTreeSet::new();
    };
    entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("hidraw"))
        })
        .collect()
}

/// Whether the hidraw node belongs to the LibrePass virtual device.
fn is_librepass_device(node: &Path) -> bool {
    let Some(name) = node.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    std::fs::read_to_string(format!("/sys/class/hidraw/{name}/device/uevent"))
        .map(|uevent| uevent.contains("HID_NAME=LibrePass Virtual Passkey"))
        .unwrap_or(false)
}

/// Wait until the hidraw node Chrome will open exists and this user may open
/// it. udev grants access to the active session a moment after the node
/// appears, and Chrome only probes a device when it shows up: a request that
/// starts earlier makes the device invisible until it is re-created.
fn wait_until_usable(before: &BTreeSet<PathBuf>, timeout: Duration) -> Result<PathBuf, String> {
    let deadline = Instant::now() + timeout;
    loop {
        let node = hidraw_nodes()
            .difference(before)
            .find(|node| is_librepass_device(node))
            .cloned();
        if let Some(node) = node {
            match OpenOptions::new().read(true).write(true).open(&node) {
                Ok(_) => return Ok(node),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "{} exists but this user may not open it; install the udev rule with \
                             `just udev-install` (then log out and back in)",
                            node.display()
                        ));
                    }
                }
                Err(e) if Instant::now() >= deadline => {
                    return Err(format!("{} cannot be opened: {e}", node.display()));
                }
                Err(_) => {}
            }
        } else if Instant::now() >= deadline {
            return Err(format!(
                "no hidraw node for “LibrePass Virtual Passkey” appeared within {timeout:?}; \
                 check `ls /dev/hidraw*` and `udevadm info -q all -n /dev/hidrawX`"
            ));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// How long to leave Chrome alone after the device has answered before acting
/// on its dialog. The dialog Chrome shows while the authenticator is still
/// working is not the one to answer, and input that comes too close to the
/// moment the dialog changes is dropped (see `BrowserAction::ContinueAccount`).
/// Chrome's dialogs are not reachable over the DevTools protocol and have no
/// X window of their own, so there is nothing to wait for but time.
const DIALOG_SETTLE: Duration = Duration::from_millis(1000);

/// A page action that did not end the way a test asked for, with everything
/// needed to see why.
pub struct Failure {
    pub message: String,
    /// The outcome the page reported, when it reported one.
    pub outcome: Option<Value>,
    pub steps: Vec<device::Step>,
}

impl Failure {
    fn report(&self, rp_log: &str) -> String {
        let mut text = self.message.clone();
        if let Some(outcome) = &self.outcome {
            let summary = serde_json::to_string(&outcome["summary"]).unwrap_or_default();
            let detail: String = serde_json::to_string(&outcome["detail"])
                .unwrap_or_default()
                .chars()
                .take(500)
                .collect();
            text.push_str(&format!(
                "\n  page outcome: ok={} summary={summary}\n  detail: {detail}",
                outcome["ok"]
            ));
        }
        text.push_str("\n  device:");
        if self.steps.is_empty() {
            text.push_str(" no prompt was shown");
        }
        for step in &self.steps {
            text.push_str(&format!("\n    {} → {}", step.prompt, step.answer));
        }
        text.push_str(&format!("\n  RP server log (tail):\n{}", rp_log));
        text
    }
}

/// What the page reported for one action: `{ op, ok, summary, detail }`.
pub type Outcome = Value;

/// What to do in Chrome's own window once the device has finished.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrowserAction {
    /// Press Escape: dismiss the dialog.
    Escape,
    /// Click "Continue" in the account picker of a sign-in without a
    /// username.
    ///
    /// A key cannot be used here. Until the authenticator has answered, the
    /// dialog shows something else with the keyboard focus on one of its own
    /// controls ("Use a phone or tablet", "Turn on" for Bluetooth, "Use a
    /// different passkey"), and Return would pick that instead. Only once the
    /// answer is in does the account picker take the place of that sheet, so
    /// "Continue" is clicked where it is known to sit: on the other sheets
    /// that spot is blank, or the "USB security key" row of the mechanism
    /// selector, which selects the very transport the device answers on.
    ///
    /// Chrome drops a click that comes within a double-click interval of the
    /// dialog changing sheets or of its previous input there — and a dropped
    /// click counts as input, so clicks closer together than that never get
    /// through. That is why the first attempt waits for `DIALOG_SETTLE` and
    /// the gaps between attempts grow (see `Env::run_action`).
    ContinueAccount,
}

/// Everything one test needs: RP server, simulator, Chrome.
pub struct Env {
    pub name: String,
    pub artifacts: PathBuf,
    pub rp: RpServer,
    pub sim: Sim,
    pub chrome: chrome::Chrome,
    /// Kept alive with the environment; dropping it deletes the vault.
    _vault_dir: tempfile::TempDir,
    steps: Vec<device::Step>,
    /// Screens seen during the last action, with their timestamps.
    screen_trail: Vec<(Instant, String)>,
    /// Runtime log lines collected during the last action.
    device_log: Vec<String>,
}

impl Env {
    /// Start everything for the test called `name`.
    ///
    /// Tests must not overlap: they share `/dev/uhid` and, without Xvfb, the
    /// display. Take the lock from [`serial`] first.
    pub fn start(name: &str) -> Result<Self, String> {
        prerequisites()?;
        let artifacts = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        std::fs::create_dir_all(&artifacts).map_err(|e| e.to_string())?;
        let rp = RpServer::start(&artifacts)?;

        // The simulator *is* the authenticator: a fresh vault, exposed through
        // the kernel's uhid so that Chrome finds it like a USB security key.
        let hidraw_before = hidraw_nodes();
        let vault_dir = tempfile::tempdir_in(&artifacts).map_err(|e| e.to_string())?;
        let mut config = SimConfig::new(vault_dir.path().join("vault.dat"));
        config.hid = true;
        let sim = Sim::spawn(config).map_err(|e| {
            format!(
                "the simulator could not expose its virtual FIDO HID device: {e}\n  \
                 /dev/uhid needs the udev rule from packaging/linux/70-librepass.rules (`just udev-install`)"
            )
        })?;
        let node = wait_until_usable(&hidraw_before, Duration::from_secs(10))?;

        let url = format!("{}/app/", rp.origin());
        let chrome = chrome::Chrome::launch(
            &url,
            &artifacts.join("chrome-profile"),
            &File::create(artifacts.join("chrome.log")).map_err(|e| e.to_string())?,
        )?;
        eprintln!(
            "[{name}] RP {} · virtual device {} · Chrome on display {}",
            rp.origin(),
            node.display(),
            chrome.display()
        );
        Ok(Self {
            name: name.to_string(),
            artifacts,
            rp,
            sim,
            chrome,
            _vault_dir: vault_dir,
            steps: Vec::new(),
            screen_trail: Vec::new(),
            device_log: Vec::new(),
        })
    }

    /// Wait until the test site has installed its hook.
    pub fn open_app(&mut self) -> Result<(), String> {
        let origin = self.rp.origin();
        self.chrome
            .wait_for(
                &format!(
                    "window.__rp && window.__rp.origin === {origin:?} ? window.__rp.origin : null"
                ),
                Duration::from_secs(20),
            )
            .map(|_| ())
    }

    /// Click page action `action` (a `data-action` of the React app) and
    /// answer the device's prompts with `touch` until the page reports an
    /// outcome.
    pub fn act(&mut self, action: &str, touch: Touch) -> Result<Outcome, Failure> {
        self.run_action(action, touch, None)
    }

    /// Like [`Env::act`], and once the device is done carry out `answer` in
    /// Chrome until the page reports an outcome. Some ceremonies only move on
    /// when the user answers a dialog of the browser itself:
    ///
    /// * a sign-in without a username shows an account picker ("Use a saved
    ///   passkey for …"); clicking "Continue" picks the listed account;
    /// * declining on the device makes Chrome ask for a PIN instead ("PIN
    ///   required"); Escape cancels and the request fails;
    /// * an already registered device makes Chrome show "Try a different
    ///   device"; Escape closes it and the request fails.
    pub fn act_then(
        &mut self,
        action: &str,
        touch: Touch,
        answer: BrowserAction,
    ) -> Result<Outcome, Failure> {
        self.run_action(action, touch, Some(answer))
    }

    fn run_action(
        &mut self,
        action: &str,
        touch: Touch,
        answer: Option<BrowserAction>,
    ) -> Result<Outcome, Failure> {
        let mut steps = Vec::new();
        // `__rp.last` belongs to this action once the page's sequence number
        // has moved past where it was before the click.
        let seq_before = self
            .chrome
            .eval("window.__rp.busy ? null : window.__rp.seq")
            .ok()
            .and_then(|seq| seq.as_i64());
        let Some(seq_before) = seq_before else {
            return Err(Failure {
                message: format!("`{action}`: the page is still busy with a previous action"),
                outcome: None,
                steps,
            });
        };
        let started = self.chrome.eval(&format!(
            "(() => {{ const b = document.querySelector('[data-action=\"{action}\"]'); \
             if (!b) return 'no such action'; if (b.disabled) return 'button disabled'; \
             b.click(); return 'clicked'; }})()"
        ));
        if started.as_ref().ok().and_then(Value::as_str) != Some("clicked") {
            return Err(Failure {
                message: format!("could not start `{action}`: {started:?}"),
                outcome: None,
                steps,
            });
        }
        let pending = format!("window.__rp.seq > {seq_before} ? window.__rp.last : null");

        let started = Instant::now();
        let deadline = started + Duration::from_secs(45);
        // How many prompts the device had answered when it was last seen done
        // (back to idle after answering one).
        let mut answered_when_done = 0usize;
        let mut device_done_at: Option<Instant> = None;
        // How long to leave before answering Chrome's dialog again. Doubled
        // after every attempt that did not end the action: Chrome forgets an
        // answer it dropped only after a while (see
        // `BrowserAction::ContinueAccount`).
        let mut answer_gap = DIALOG_SETTLE;
        let mut last_answer: Option<Instant> = None;
        self.screen_trail.clear();
        self.device_log.clear();
        let result = loop {
            self.record_screen();
            self.collect_device_log();
            match device::answer_one(&self.sim, touch) {
                Ok(Some(step)) => steps.push(step),
                Ok(None) => {}
                Err(e) => {
                    break Err(Failure {
                        message: format!("`{action}`: {e}"),
                        outcome: self.chrome.eval(&pending).ok().filter(Value::is_object),
                        steps: steps.clone(),
                    });
                }
            }
            let outcome = self.chrome.eval(&pending).unwrap_or(Value::Null);
            if outcome.is_object() {
                break Ok(outcome);
            }
            let idle = matches!(self.sim.state(), ScreenState::Idle);
            // The device has just finished answering a prompt.
            if idle && steps.len() > answered_when_done {
                answered_when_done = steps.len();
                device_done_at = Some(Instant::now());
                // Whatever Chrome shows next is a new dialog: it gets the
                // full wait, and the gaps between attempts start over.
                last_answer = None;
                answer_gap = DIALOG_SETTLE;
            }
            // The device is done and the page is still waiting: Chrome is
            // showing its own dialog. It is complete only once Chrome has the
            // device's answer, so the dialog is left alone for `DIALOG_SETTLE`
            // from when the device went back to idle after answering a prompt.
            // A device that shows no prompt at all answers without asking, as
            // soon as the action starts, and the wait is taken from there.
            // (The device is idle before the request reaches it as well,
            // which is why being idle alone does not count.)
            if let Some(answer) = answer
                && idle
                && Instant::now() >= device_done_at.unwrap_or(started) + DIALOG_SETTLE
                && last_answer.is_none_or(|last| last.elapsed() >= answer_gap)
            {
                last_answer = Some(Instant::now());
                answer_gap = answer_gap.saturating_mul(2);
                let done = match answer {
                    BrowserAction::Escape => self.chrome.press_key("Escape"),
                    BrowserAction::ContinueAccount => self.chrome.click_continue(),
                };
                if let Err(e) = done {
                    break Err(Failure {
                        message: format!("`{action}`: {e}"),
                        outcome: None,
                        steps: steps.clone(),
                    });
                }
            }
            if Instant::now() >= deadline {
                break Err(Failure {
                    message: format!("`{action}` did not finish within 45 s"),
                    outcome: outcome.is_object().then_some(outcome),
                    steps: steps.clone(),
                });
            }
            std::thread::sleep(Duration::from_millis(30));
        };
        self.steps = steps;
        result
    }

    /// What the device showed, and how it was answered, during the last action.
    pub fn steps(&self) -> &[device::Step] {
        &self.steps
    }

    /// Remember the current screen when it differs from the last one remembered.
    fn record_screen(&mut self) {
        let summary = self.sim.state().summary();
        if self
            .screen_trail
            .last()
            .is_none_or(|(_, last)| last != &summary)
        {
            self.screen_trail.push((Instant::now(), summary));
        }
    }

    /// Collect the log lines the runtime emitted so far (the simulator's own
    /// console output, e.g. "Passkey created" or a failed sign-in).
    fn collect_device_log(&mut self) {
        while let Some(RuntimeEvent::Log(level, text)) = self.sim.try_recv_event() {
            self.device_log.push(format!("{level:?} {text}"));
        }
    }

    /// The screens the device went through during the last action, relative to
    /// the first one, and what its runtime logged.
    fn device_trail(&self) -> String {
        let mut text = String::from("\n  device screens:");
        let Some((start, _)) = self.screen_trail.first() else {
            return text + " (none)";
        };
        for (at, screen) in &self.screen_trail {
            text.push_str(&format!(
                "\n    +{:7.1} ms  {screen}",
                at.duration_since(*start).as_secs_f64() * 1000.0
            ));
        }
        text.push_str("\n  device log:");
        if self.device_log.is_empty() {
            text.push_str(" (nothing)");
        }
        for line in self.device_log.iter().rev().take(25).rev() {
            text.push_str(&format!("\n    {line}"));
        }
        text
    }

    /// Save a screenshot and Chrome's device log, and build the full report
    /// for `failure`.
    pub fn report(&mut self, failure: &Failure) -> String {
        self.record_screen();
        self.collect_device_log();
        let mut text = format!(
            "[{}] {}{}",
            self.name,
            failure.report(&self.rp.log_tail()),
            self.device_trail()
        );
        if self
            .chrome
            .screenshot(&self.artifacts.join("failure.png"))
            .is_ok()
        {
            text.push_str(&format!(
                "\n  screenshot: {}",
                self.artifacts.join("failure.png").display()
            ));
        }
        // Chrome's view of the authenticator, which says where a request that
        // never came back got stuck. Reading it moves the focus away from the
        // app, which is harmless now that the case has failed.
        let log_path = self.artifacts.join("chrome-device-log.txt");
        match self.chrome.device_log() {
            Ok(log) => {
                let _ = std::fs::write(&log_path, &log);
                text.push_str(&format!(
                    "\n  Chrome device log ({}, newest first):",
                    log_path.display()
                ));
                let is_authenticator_news = |line: &&str| {
                    line.starts_with("FIDO ")
                        || line.starts_with("HID ")
                        || line.starts_with("    ")
                };
                for line in log.lines().filter(is_authenticator_news).take(40) {
                    text.push_str(&format!("\n    {line}"));
                }
            }
            Err(e) => text.push_str(&format!("\n  Chrome device log: unavailable ({e})")),
        }
        text.push_str(&format!("\n  artifacts: {}", self.artifacts.display()));
        text
    }
}

/// `summary.<key>` of an outcome (null when the key is absent).
pub fn summary(outcome: &Outcome, key: &str) -> Value {
    outcome["summary"][key].clone()
}

/// Assert `condition` for `outcome`; on failure report the environment.
macro_rules! check {
    ($env:expr, $outcome:expr, $condition:expr, $($arg:tt)*) => {
        if !$condition {
            let failure = support::Failure {
                message: format!($($arg)*),
                outcome: Some($outcome.clone()),
                steps: $env.steps().to_vec(),
            };
            panic!("{}", $env.report(&failure));
        }
    };
}

/// The outcome of an action that must succeed.
pub fn ok(result: Result<Outcome, Failure>, env: &mut Env) -> Outcome {
    match result {
        Ok(outcome) if outcome["ok"] == Value::Bool(true) => outcome,
        Ok(outcome) => {
            let failure = Failure {
                message: format!(
                    "`{}` was expected to succeed",
                    outcome["op"].as_str().unwrap_or("?")
                ),
                outcome: Some(outcome),
                steps: env.steps().to_vec(),
            };
            panic!("{}", env.report(&failure))
        }
        Err(failure) => panic!("{}", env.report(&failure)),
    }
}

/// The outcome of an action that must fail on the page (for example because
/// the user declined on the device).
pub fn page_error(result: Result<Outcome, Failure>, env: &mut Env) -> Outcome {
    match result {
        Ok(outcome) if outcome["ok"] == Value::Bool(false) => outcome,
        Ok(outcome) => {
            let failure = Failure {
                message: format!(
                    "`{}` was expected to fail",
                    outcome["op"].as_str().unwrap_or("?")
                ),
                outcome: Some(outcome),
                steps: env.steps().to_vec(),
            };
            panic!("{}", env.report(&failure))
        }
        Err(failure) => panic!("{}", env.report(&failure)),
    }
}

static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Take the lock that keeps the tests from overlapping; hold it for the whole
/// test body (so cargo's own thread pool does not matter).
pub fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Names of the authenticator-data flags set in `flags` (UP, UV, AT).
pub fn flag_names(flags: u64) -> String {
    [(0x01, "UP"), (0x04, "UV"), (0x40, "AT")]
        .into_iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, name)| name)
        .collect::<Vec<_>>()
        .join("|")
}
