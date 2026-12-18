//! Launching Chrome on a private X display and driving it over the DevTools
//! protocol.
//!
//! Chrome is started with `--remote-debugging-pipe`: the protocol messages are
//! the usual JSON objects, exchanged over file descriptors 3 (Chrome reads) and
//! 4 (Chrome writes) and terminated with a NUL byte. That needs no WebSocket
//! client and no debugging port, so nothing else on the machine can reach the
//! browser profile.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{Value, json};

/// Chrome binary candidates, in order of preference.
const CHROME_NAMES: [&str; 5] = [
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "chrome",
];
/// How long a single DevTools call may wait for its reply.
const CALL_TIMEOUT: Duration = Duration::from_secs(60);

/// Turns `chrome://device-log` into one line per entry — `<category> <level>
/// [hh:mm:ss] <message>`, continuation lines indented — newest first. The
/// page lists category, level, timestamp and message as separate lines.
const DEVICE_LOG_SCRIPT: &str = r#"(() => {
  const app = document.querySelector('device-log-app');
  const root = app && app.shadowRoot;
  if (!root) return 'device-log-app has no shadow root (page not ready?)';
  const lines = root.textContent.split('\n').map((s) => s.trim()).filter(Boolean);
  // The header ends with the last entry of its list of log types.
  const header = lines.lastIndexOf('USB');
  const categories = new Set(['Bluetooth', 'Camera', 'Display', 'Extensions', 'FIDO', 'Firmware',
    'Geolocation', 'HID', 'Login', 'Memory', 'Network', 'Power', 'Printer', 'Serial', 'USB']);
  const levels = new Set(['Error', 'User', 'Event', 'Debug']);
  const out = [];
  let category = '', level = '', entry = null;
  const flush = () => {
    if (entry) out.push(`${entry.category} ${entry.level} [${entry.time}] ${entry.text.join('\n    ')}`);
  };
  for (const line of lines.slice(header + 1)) {
    if (categories.has(line)) { flush(); category = line; entry = null; continue; }
    if (levels.has(line)) { level = line; continue; }
    const stamp = /^\[(\d\d:\d\d:\d\d)\]$/.exec(line);
    if (stamp) { flush(); entry = { category, level, time: stamp[1], text: [] }; continue; }
    if (entry) entry.text.push(line);
  }
  flush();
  return out.join('\n');
})()"#;

/// Locate an executable on `PATH`.
pub fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}

/// Locate the Chrome binary: `LIBREPASS_E2E_CHROME`, then the `PATH`.
pub fn chrome_binary() -> Result<PathBuf, String> {
    if let Some(custom) = std::env::var_os("LIBREPASS_E2E_CHROME") {
        let path = PathBuf::from(&custom);
        if !path.is_file() {
            return Err(format!(
                "LIBREPASS_E2E_CHROME={} is not a file",
                Path::new(&custom).display()
            ));
        }
        return Ok(path);
    }
    CHROME_NAMES
        .iter()
        .find_map(|name| which(name))
        .ok_or_else(|| {
            "no Chrome/Chromium found (looked for google-chrome, google-chrome-stable, chromium, \
             chromium-browser, chrome); set LIBREPASS_E2E_CHROME"
                .to_string()
        })
}

/// Start an Xvfb server on a free display and return it with its `DISPLAY`
/// value. Without Xvfb the current `DISPLAY` is used instead (`None`): the
/// window then shows up on the desktop running the test.
fn start_display(stderr: &File) -> Result<(Option<Child>, String), String> {
    if which("Xvfb").is_none() {
        return match std::env::var("DISPLAY") {
            Ok(fallback) if !fallback.is_empty() => Ok((None, fallback)),
            _ => Err(
                "neither Xvfb nor a DISPLAY is available (install Xvfb, or export DISPLAY)".into(),
            ),
        };
    }
    let mut last_error = String::new();
    for number in 90..600 {
        // The lock file is what X servers arbitrate on; a socket left behind
        // by a killed server is no obstacle (the new server replaces it).
        if Path::new(&format!("/tmp/.X{number}-lock")).exists() {
            continue;
        }
        let Ok(mut child) = Command::new("Xvfb")
            .arg(format!(":{number}"))
            .args([
                "-screen",
                "0",
                "1600x1000x24",
                "-nolisten",
                "tcp",
                "-noreset",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr.try_clone().map_err(|e| e.to_string())?))
            .spawn()
        else {
            last_error = "could not start Xvfb".into();
            continue;
        };
        let socket = PathBuf::from(format!("/tmp/.X11-unix/X{number}"));
        let deadline = Instant::now() + Duration::from_secs(5);
        while !socket.exists() {
            let gone = match child.try_wait().map_err(|e| e.to_string())? {
                Some(status) => Some(format!("Xvfb :{number} exited with {status}")),
                None if Instant::now() >= deadline => Some(format!(
                    "Xvfb :{number} did not create {}",
                    socket.display()
                )),
                None => None,
            };
            match gone {
                Some(error) => {
                    stop_display_server(&mut child);
                    last_error = error;
                    break;
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        if socket.exists() {
            return Ok((Some(child), format!(":{number}")));
        }
    }
    Err(format!(
        "no free X display for Xvfb (last error: {last_error})"
    ))
}

/// Turn off "offer to translate" in the fresh profile. The test site is in
/// Chinese and the browser's UI language is not, so Chrome would otherwise
/// open its translate bubble next to the page — another of the browser's
/// own windows in the way of the keys meant for its WebAuthn dialog, which
/// go to whatever has the keyboard focus.
fn disable_translate_prompt(profile_dir: &Path) {
    let preferences = profile_dir.join("Default").join("Preferences");
    let _ = std::fs::create_dir_all(preferences.parent().expect("parent directory"));
    let _ = std::fs::write(&preferences, r#"{"translate": {"enabled": false}}"#);
}

/// A `(read, write)` pipe whose ends are closed on exec.
fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    // SAFETY: `pipe2` writes two valid descriptors into `fds`, which are each
    // transferred to an `OwnedFd` exactly once.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the descriptors are valid and not owned elsewhere.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

/// Stop an Xvfb server. It removes its lock file and socket on the way out
/// when asked politely; killing it would leave both in `/tmp`, and the next
/// display search would skip that number for good.
fn stop_display_server(child: &mut Child) {
    // SAFETY: the pid belongs to a child this process has not reaped yet.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            _ => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Block until `fd` is readable; `Err` when the wait times out.
fn wait_readable(fd: i32) -> Result<(), String> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid pollfd for the duration of the call.
    let ready = unsafe {
        libc::poll(
            &mut pfd,
            1,
            CALL_TIMEOUT.as_millis().min(i32::MAX as u128) as i32,
        )
    };
    match ready {
        0 => Err("DevTools call timed out waiting for Chrome".to_string()),
        n if n < 0 => Err(io::Error::last_os_error().to_string()),
        _ => Ok(()),
    }
}

/// A Chrome instance with one attached page.
pub struct Chrome {
    child: Child,
    display_server: Option<Child>,
    display: String,
    /// Our write end of Chrome's fd 3.
    to_browser: File,
    /// Our read end of Chrome's fd 4.
    from_browser: File,
    /// Bytes read from Chrome that do not yet form a whole message.
    pending: Vec<u8>,
    next_id: u64,
    session: String,
}

impl Chrome {
    /// Launch Chrome on its own display and open `url` in a new tab.
    pub fn launch(url: &str, profile_dir: &Path, stderr: &File) -> Result<Self, String> {
        let binary = chrome_binary()?;
        let (display_server, display) = start_display(stderr)?;
        let (chrome_reads, we_write) = pipe().map_err(|e| format!("pipe: {e}"))?;
        let (we_read, chrome_writes) = pipe().map_err(|e| format!("pipe: {e}"))?;

        disable_translate_prompt(profile_dir);
        let mut command = Command::new(&binary);
        command
            .arg(format!("--user-data-dir={}", profile_dir.display()))
            .arg("--remote-debugging-pipe")
            // The virtual authenticator is an X11 HID device; stay on X11 even
            // when the session is Wayland so the window (and xdotool) behave
            // the same everywhere.
            .arg("--ozone-platform=x11")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--window-size=1280,900")
            // `click_continue` finds a button of Chrome's dialog from the
            // window's geometry in pixels, which must not depend on the scale
            // of the display (a HiDPI desktop, when Xvfb is missing).
            .arg("--force-device-scale-factor=1")
            .arg("about:blank")
            .env("DISPLAY", &display)
            .env_remove("WAYLAND_DISPLAY")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr.try_clone().map_err(|e| e.to_string())?));
        // `LIBREPASS_E2E_DEBUG_PORT`: also take DevTools clients on this TCP
        // port while a case runs, to look over the test's shoulder —
        // `chrome://device-log` there shows the CTAP2 exchange and why Chrome
        // set a device aside.
        if let Some(port) = std::env::var_os("LIBREPASS_E2E_DEBUG_PORT") {
            command.arg(format!(
                "--remote-debugging-port={}",
                port.to_string_lossy()
            ));
        }
        // SAFETY: only async-signal-safe calls (fcntl, dup2, close) run between
        // fork and exec.
        unsafe {
            command.pre_exec(move || {
                // Move both ends above 4 first so neither dup2 can clobber the
                // other, then put them exactly where Chrome expects them. The
                // copies are closed when they go out of scope.
                let read_copy = libc::fcntl(chrome_reads.as_raw_fd(), libc::F_DUPFD, 10);
                let write_copy = libc::fcntl(chrome_writes.as_raw_fd(), libc::F_DUPFD, 10);
                if read_copy < 0 || write_copy < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: fcntl returned two fresh descriptors.
                let copies = (
                    OwnedFd::from_raw_fd(read_copy),
                    OwnedFd::from_raw_fd(write_copy),
                );
                if libc::dup2(copies.0.as_raw_fd(), 3) < 0
                    || libc::dup2(copies.1.as_raw_fd(), 4) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", binary.display()))?;
        // Chrome's ends were only needed in the child (as fds 3 and 4); they
        // live in the pre-exec closure that the `Command` still owns.
        drop(command);
        let mut chrome = Self {
            child,
            display_server,
            display,
            to_browser: File::from(we_write),
            from_browser: File::from(we_read),
            pending: Vec::new(),
            next_id: 0,
            session: String::new(),
        };

        let target = chrome.call(None, "Target.createTarget", json!({ "url": "about:blank" }))?;
        let target_id = target["targetId"]
            .as_str()
            .ok_or_else(|| format!("Target.createTarget returned {target}"))?
            .to_string();
        let attached = chrome.call(
            None,
            "Target.attachToTarget",
            json!({ "targetId": target_id, "flatten": true }),
        )?;
        chrome.session = attached["sessionId"]
            .as_str()
            .ok_or_else(|| format!("Target.attachToTarget returned {attached}"))?
            .to_string();
        let session = chrome.session.clone();
        chrome.call(Some(&session), "Page.navigate", json!({ "url": url }))?;
        Ok(chrome)
    }

    /// The `DISPLAY` the window is on (for xdotool).
    pub fn display(&self) -> &str {
        &self.display
    }

    fn read_message(&mut self) -> Result<Value, String> {
        loop {
            if let Some(pos) = self.pending.iter().position(|&b| b == 0) {
                let message: Vec<u8> = self.pending.drain(..=pos).collect();
                let text = String::from_utf8_lossy(&message[..message.len() - 1]).into_owned();
                return serde_json::from_str(&text)
                    .map_err(|e| format!("malformed DevTools message ({e}): {text}"));
            }
            wait_readable(self.from_browser.as_raw_fd())?;
            let mut chunk = [0u8; 64 * 1024];
            let n = self
                .from_browser
                .read(&mut chunk)
                .map_err(|e| format!("reading from Chrome: {e}"))?;
            if n == 0 {
                return Err("Chrome closed the DevTools pipe (did it crash?)".to_string());
            }
            self.pending.extend_from_slice(&chunk[..n]);
        }
    }

    /// Send one command and wait for its reply. Events that arrive on the way
    /// carry no id and are skipped.
    fn call(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        self.next_id += 1;
        let mut message = json!({ "id": self.next_id, "method": method, "params": params });
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        let mut bytes = serde_json::to_vec(&message).map_err(|e| e.to_string())?;
        bytes.push(0);
        self.to_browser
            .write_all(&bytes)
            .map_err(|e| format!("writing to Chrome: {e}"))?;
        loop {
            let reply = self.read_message()?;
            if reply["id"].as_u64() != Some(self.next_id) {
                continue;
            }
            if let Some(error) = reply.get("error") {
                return Err(format!("{method} failed: {error}"));
            }
            return Ok(reply["result"].clone());
        }
    }

    fn page_call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let session = self.session.clone();
        self.call(Some(&session), method, params)
    }

    /// Evaluate `expression` in the page and return its JSON value.
    pub fn eval(&mut self, expression: &str) -> Result<Value, String> {
        // WebAuthn requires the click that starts a ceremony to carry a
        // transient user activation, which `userGesture` provides.
        self.page_call(
            "Runtime.evaluate",
            json!({ "expression": expression, "awaitPromise": true, "returnByValue": true, "userGesture": true }),
        )
        .and_then(|result| {
            if let Some(exception) = result.get("exceptionDetails") {
                return Err(exception["exception"]["description"]
                    .as_str()
                    .or_else(|| exception["text"].as_str())
                    .unwrap_or("script exception")
                    .to_string());
            }
            Ok(result["result"]["value"].clone())
        })
    }

    /// Poll `expression` every 50 ms until it yields a value that is neither
    /// null nor false, and return that value.
    pub fn wait_for(&mut self, expression: &str, timeout: Duration) -> Result<Value, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let last = self.eval(expression)?;
            if !last.is_null() && last.as_bool() != Some(false) {
                return Ok(last);
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "timed out after {timeout:?} waiting for `{expression}` (last value: {last})"
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Save a PNG screenshot of the page to `path`.
    pub fn screenshot(&mut self, path: &Path) -> Result<(), String> {
        let result = self.page_call("Page.captureScreenshot", json!({ "format": "png" }))?;
        let data = result["data"].as_str().ok_or("screenshot without data")?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(data)
            .map_err(|e| e.to_string())?;
        std::fs::write(path, bytes).map_err(|e| e.to_string())
    }

    /// What Chrome made of the authenticator: the entries of
    /// `chrome://device-log`, newest first — the CTAP2 exchange, and the
    /// reason Chrome set a device aside ("FIDO HID device timeout", "CBOR
    /// parse error from GetInfo response", ...).
    ///
    /// Reading the log means opening a tab, which takes the focus away from
    /// the app, and a WebAuthn request of a page without focus fails on the
    /// spot ("NotAllowedError: ... because the page does not have focus").
    /// Call it only once the case has already failed.
    pub fn device_log(&mut self) -> Result<String, String> {
        let created = self.call(
            None,
            "Target.createTarget",
            json!({ "url": "chrome://device-log/" }),
        )?;
        let target = created["targetId"]
            .as_str()
            .ok_or_else(|| format!("Target.createTarget returned {created}"))?
            .to_string();
        let attached = self.call(
            None,
            "Target.attachToTarget",
            json!({ "targetId": target, "flatten": true }),
        )?;
        let session = attached["sessionId"]
            .as_str()
            .ok_or_else(|| format!("Target.attachToTarget returned {attached}"))?
            .to_string();
        // The page hands out the log in batches, seconds apart: read until
        // it has been quiet for a while, not merely until two reads agree.
        let deadline = Instant::now() + Duration::from_secs(25);
        let quiet_after = Duration::from_millis(2500);
        let mut text = String::new();
        let mut last_change = Instant::now();
        while last_change.elapsed() < quiet_after && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(300));
            let fresh = self.device_log_text(&session)?;
            if fresh != text {
                text = fresh;
                last_change = Instant::now();
            }
        }
        let _ = self.call(None, "Target.closeTarget", json!({ "targetId": target }));
        Ok(text)
    }

    fn device_log_text(&mut self, session: &str) -> Result<String, String> {
        let read = self.call(
            Some(session),
            "Runtime.evaluate",
            json!({ "expression": DEVICE_LOG_SCRIPT, "returnByValue": true }),
        )?;
        read["result"]["value"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| format!("chrome://device-log could not be read: {read}"))
    }

    /// Press a key in the focused window. Chrome's own WebAuthn dialogs (the
    /// "PIN required" prompt after a decline on the device, the "already
    /// registered" notice) are browser UI, out of reach of the DevTools
    /// protocol, so the key goes through X. The account picker is answered
    /// with a click instead (`click_continue`).
    pub fn press_key(&self, key: &str) -> Result<(), String> {
        let status = Command::new("xdotool")
            .env("DISPLAY", &self.display)
            .args(["key", "--clearmodifiers", key])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| {
                format!("xdotool (required for Chrome's own dialogs) could not be started: {e}")
            })?;
        status
            .success()
            .then_some(())
            .ok_or_else(|| format!("xdotool key {key} failed"))
    }

    /// Run an xdotool query on the test's display and return what it printed.
    fn xdotool(&self, args: &[&str]) -> Result<String, String> {
        let output = Command::new("xdotool")
            .env("DISPLAY", &self.display)
            .args(args)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| {
                format!("xdotool (required for Chrome's own dialogs) could not be started: {e}")
            })?;
        if !output.status.success() {
            // `xdotool search` exits with 1 when nothing on the display
            // matches, which is an answer, not a failure.
            if args.first() == Some(&"search") && output.status.code() == Some(1) {
                return Ok(String::new());
            }
            return Err(format!(
                "xdotool {} failed with {}",
                args.join(" "),
                output.status
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// Click "Continue" in the account picker of a sign-in without a username
    /// (see `BrowserAction::ContinueAccount`).
    ///
    /// The picker is 450 px wide, centred at the top of the browser window,
    /// and its "Continue" button sits at a fixed offset from the top centre
    /// of the window, so the button is located from the window's geometry
    /// instead of from a place on the screen. The widest visible Chrome
    /// window on the display is taken for the browser window: on the display
    /// the test starts for itself there is no other.
    pub fn click_continue(&self) -> Result<(), String> {
        // Where "Continue" sits: 160 px right of the window's centre line
        // (the button is on the right of the picker's bottom row) and 384 px
        // below the window's top edge (title bar and toolbar included).
        const CONTINUE_FROM_TOP_CENTRE: (i32, i32) = (160, 384);

        // Every visible Chrome window with its width and origin.
        let mut windows = Vec::new();
        for class in ["google-chrome", "chromium"] {
            let found = self.xdotool(&["search", "--onlyvisible", "--classname", class])?;
            for id in found.split_whitespace() {
                let geometry = self.xdotool(&["getwindowgeometry", "--shell", id])?;
                let field = |prefix: &str| {
                    geometry
                        .lines()
                        .find_map(|line| line.strip_prefix(prefix))
                        .and_then(|value| value.trim().parse::<i32>().ok())
                };
                if let (Some(x), Some(y), Some(width)) = (field("X="), field("Y="), field("WIDTH="))
                {
                    windows.push((width, (x, y)));
                }
            }
        }
        let Some((width, (x, y))) = windows.into_iter().max_by_key(|(width, _)| *width) else {
            return Ok(());
        };
        let (x, y) = (
            x + width / 2 + CONTINUE_FROM_TOP_CENTRE.0,
            y + CONTINUE_FROM_TOP_CENTRE.1,
        );
        let (x, y) = (x.to_string(), y.to_string());
        self.xdotool(&["mousemove", &x, &y, "click", "1"])?;
        Ok(())
    }
}

impl Drop for Chrome {
    fn drop(&mut self) {
        // The profile is a scratch directory, so Chrome may simply be killed.
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(server) = &mut self.display_server {
            stop_display_server(server);
        }
    }
}
