//! Building LibreKey firmware from the host application.
//!
//! Runs the LibreKey checkout's own `cargo build` (the same commands the
//! `just` recipes wrap) in-process with streamed output:
//!
//! * CH32V203 / STM32F411 / RP2040 — `cargo build -p <pkg> --release --target <triple>`;
//! * ESP32 family — the same plus `--no-default-features --features <chip>`,
//!   then copies the shared `librekey-esp32` binary to the per-chip name the
//!   packaging script and [`crate::artifacts`] expect.
//!
//! Cancellation kills the cargo process tree entry (`cargo` itself); build
//! output already written stays on disk.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::catalog::{BoardId, BoardSpec, FlashMethod, find_board};

/// The cargo invocation for one board, derived from its catalog entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BuildPlan {
    /// Arguments passed to `cargo` (program is always `cargo`).
    pub args: Vec<String>,
    /// Binary cargo writes, relative to the librekey repository root.
    pub output: PathBuf,
    /// Optional per-chip copy destination (ESP32 family), relative to root.
    pub copy_to: Option<PathBuf>,
}

/// One event streamed out of a running build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BuildEvent {
    /// A line from cargo's stdout/stderr.
    Line(String),
    /// The build ended. `ok` is false when cargo failed, the build was
    /// cancelled, or the post-build copy failed.
    Finished {
        ok: bool,
        cancelled: bool,
        secs: u64,
        detail: String,
    },
}

/// A running build; drop or call [`BuildSession::cancel`] to stop it.
pub struct BuildSession {
    rx: Receiver<BuildEvent>,
    child: Arc<Mutex<Child>>,
    cancelled: Arc<AtomicBool>,
}

impl BuildSession {
    /// Non-blocking poll for the next event.
    pub fn try_recv(&self) -> Option<BuildEvent> {
        self.rx.try_recv().ok()
    }

    /// Stop the build: marks it cancelled and kills the cargo process.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
        }
    }
}

/// Compute the cargo invocation for a board.
pub fn plan(spec: &BoardSpec) -> BuildPlan {
    let mut args = vec![
        "build".to_string(),
        "-p".to_string(),
        spec.package.to_string(),
        "--release".to_string(),
        "--target".to_string(),
        spec.target.to_string(),
    ];
    let release_dir = format!("target/{}/release", spec.target);
    let (bin_name, copy_name) = match spec.method {
        FlashMethod::EspFlash { chip, .. } => {
            args.push("--no-default-features".to_string());
            args.push("--features".to_string());
            args.push(chip.to_string());
            (
                "librekey-esp32".to_string(),
                Some(format!("librekey-{chip}")),
            )
        }
        FlashMethod::ProbeRs { .. } => (spec.elf_name.trim_end_matches(".elf").to_string(), None),
    };
    BuildPlan {
        args,
        output: PathBuf::from(&release_dir).join(bin_name),
        copy_to: copy_name.map(|name| PathBuf::from(&release_dir).join(name)),
    }
}

/// Start building one board's firmware in the librekey checkout at `root`.
pub fn start(root: &Path, board: BoardId) -> Result<BuildSession, String> {
    let spec = find_board(board);
    if !root.join("Cargo.toml").is_file() {
        return Err(format!(
            "LibreKey 工程路径无效：{}（缺少 Cargo.toml）",
            root.display()
        ));
    }
    let plan = plan(spec);
    // Resolve cargo through PATH and ~/.cargo/bin (GUI apps launched from
    // Finder/Dock do not inherit the shell's PATH entries).
    let cargo = crate::doctor::find_tool("cargo")
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "cargo".to_string());
    spawn(
        root,
        &cargo,
        &plan.args,
        plan.output,
        plan.copy_to,
        Some("Cargo.toml"),
    )
}

/// Spawn `program args...` in `root` and stream lines + a final event.
///
/// `required` is an optional file (relative to root) checked before spawning
/// and included in the spawn error message; `sh` tests pass `None`.
fn spawn(
    root: &Path,
    program: &str,
    args: &[String],
    output: PathBuf,
    copy_to: Option<PathBuf>,
    required: Option<&str>,
) -> Result<BuildSession, String> {
    if let Some(req) = required
        && !root.join(req).is_file()
    {
        return Err(format!("缺少 {req}：{}", root.display()));
    }
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("无法启动 {program}（{e}）；请确认已安装 Rust 工具链"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let child = Arc::new(Mutex::new(child));
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let started = Instant::now();

    let stdout_reader = spawn_reader(stdout, tx.clone());
    let stderr_reader = spawn_reader(stderr, tx.clone());

    let child_watch = Arc::clone(&child);
    let cancelled_watch = Arc::clone(&cancelled);
    let root = root.to_path_buf();
    let needs_copy = copy_to.is_some();
    thread::spawn(move || {
        let status = loop {
            let polled = child_watch
                .lock()
                .ok()
                .and_then(|mut c| c.try_wait().ok().flatten());
            if let Some(status) = polled {
                break Some(status);
            }
            if cancelled_watch.load(Ordering::SeqCst) {
                // Give the killed process a moment to be reaped; if it does
                // not exit promptly, report cancellation without a status.
                for _ in 0..20 {
                    thread::sleep(Duration::from_millis(50));
                    if child_watch
                        .lock()
                        .ok()
                        .and_then(|mut c| c.try_wait().ok().flatten())
                        .is_some()
                    {
                        break;
                    }
                }
                break None;
            }
            thread::sleep(Duration::from_millis(60));
        };
        let _ = stdout_reader.join();
        let _ = stderr_reader.join();

        let was_cancelled = cancelled_watch.load(Ordering::SeqCst);
        let secs = started.elapsed().as_secs();
        let finished = if was_cancelled {
            BuildEvent::Finished {
                ok: false,
                cancelled: true,
                secs,
                detail: "已取消构建".to_string(),
            }
        } else {
            match status {
                Some(st) if st.success() => {
                    let dest = copy_to.unwrap_or(output);
                    match copy_output(&root, &dest, needs_copy) {
                        Ok(()) => BuildEvent::Finished {
                            ok: true,
                            cancelled: false,
                            secs,
                            detail: dest.display().to_string(),
                        },
                        Err(err) => BuildEvent::Finished {
                            ok: false,
                            cancelled: false,
                            secs,
                            detail: err,
                        },
                    }
                }
                Some(st) => BuildEvent::Finished {
                    ok: false,
                    cancelled: false,
                    secs,
                    detail: format!("cargo build 失败（{}）", exit_label(st)),
                },
                None => BuildEvent::Finished {
                    ok: false,
                    cancelled: true,
                    secs,
                    detail: "已取消构建".to_string(),
                },
            }
        };
        let _ = tx.send(finished);
    });

    Ok(BuildSession {
        rx,
        child,
        cancelled,
    })
}

/// ESP32 builds share one cargo binary name; copy it to the per-chip output.
fn copy_output(root: &Path, dest: &Path, needs_copy: bool) -> Result<(), String> {
    let dest_abs = root.join(dest);
    if needs_copy {
        let release_dir = dest.parent().unwrap_or(Path::new(""));
        let src = root.join(release_dir).join("librekey-esp32");
        std::fs::copy(&src, &dest_abs).map_err(|e| {
            format!(
                "构建成功但复制产物失败：{} → {}（{e}）",
                src.display(),
                dest_abs.display()
            )
        })?;
    } else if !dest_abs.is_file() {
        return Err(format!(
            "cargo 报告成功但未找到产物：{}",
            dest_abs.display()
        ));
    }
    Ok(())
}

fn exit_label(status: std::process::ExitStatus) -> String {
    match status.code() {
        Some(code) => format!("退出码 {code}"),
        None => "被信号终止".to_string(),
    }
}

fn spawn_reader(
    pipe: Option<impl std::io::Read + Send + 'static>,
    tx: Sender<BuildEvent>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let Some(pipe) = pipe else {
            return;
        };
        let reader = BufReader::new(pipe);
        for line in reader.lines() {
            match line {
                Ok(line) => {
                    if tx.send(BuildEvent::Line(line)).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::boards;

    #[test]
    fn plans_match_justfile_recipes() {
        let ch32 = plan(find_board(BoardId::Ch32v203));
        assert_eq!(
            ch32.args,
            vec![
                "build",
                "-p",
                "librekey-fw-ch32v203",
                "--release",
                "--target",
                "riscv32imc-unknown-none-elf"
            ]
        );
        assert_eq!(
            ch32.output,
            PathBuf::from("target/riscv32imc-unknown-none-elf/release/librekey-ch32v203")
        );
        assert!(ch32.copy_to.is_none());

        let c6 = plan(find_board(BoardId::Esp32C6));
        assert_eq!(
            c6.args,
            vec![
                "build",
                "-p",
                "librekey-fw-esp32",
                "--release",
                "--target",
                "riscv32imac-unknown-none-elf",
                "--no-default-features",
                "--features",
                "esp32c6"
            ]
        );
        assert_eq!(
            c6.output,
            PathBuf::from("target/riscv32imac-unknown-none-elf/release/librekey-esp32")
        );
        assert_eq!(
            c6.copy_to,
            Some(PathBuf::from(
                "target/riscv32imac-unknown-none-elf/release/librekey-esp32c6"
            ))
        );

        let rp = plan(find_board(BoardId::Rp2040));
        assert_eq!(rp.args[2], "librekey-fw-rp2040");
        assert_eq!(rp.args[5], "thumbv6m-none-eabi");
        assert_eq!(
            rp.output,
            PathBuf::from("target/thumbv6m-none-eabi/release/librekey-rp2040")
        );
        assert_eq!(boards().len(), 9);
    }

    fn wait_finished(session: &BuildSession) -> (Vec<String>, BuildEvent) {
        let mut lines = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            while let Some(event) = session.try_recv() {
                match event {
                    BuildEvent::Line(l) => lines.push(l),
                    finished @ BuildEvent::Finished { .. } => return (lines, finished),
                }
            }
            assert!(Instant::now() < deadline, "build did not finish in time");
            thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn streams_lines_and_copies_the_output() {
        let tmp = tempfile::tempdir().unwrap();
        let out_dir = tmp.path().join("target/x/release");
        std::fs::create_dir_all(&out_dir).unwrap();
        std::fs::write(out_dir.join("librekey-esp32"), b"elf-bytes").unwrap();
        let root = tmp.path();
        let args = vec![
            "-c".to_string(),
            "echo compiling; echo warning >&2; echo finished".to_string(),
        ];
        let dest = PathBuf::from("target/x/release/librekey-esp32c3");
        let session = spawn(
            root,
            "/bin/sh",
            &args,
            PathBuf::from("target/x/release/librekey-esp32"),
            Some(dest.clone()),
            None,
        )
        .unwrap();
        let (lines, finished) = wait_finished(&session);
        assert!(lines.iter().any(|l| l.contains("compiling")), "{lines:?}");
        assert!(lines.iter().any(|l| l.contains("warning")), "{lines:?}");
        match finished {
            BuildEvent::Finished { ok, detail, .. } => {
                assert!(ok, "{detail}");
                assert_eq!(detail, dest.display().to_string());
            }
            _ => unreachable!(),
        }
        assert_eq!(std::fs::read(root.join(&dest)).unwrap(), b"elf-bytes");
    }

    #[test]
    fn reports_failure_and_cancellation() {
        let tmp = tempfile::tempdir().unwrap();
        let args = vec!["-c".to_string(), "echo boom >&2; exit 3".to_string()];
        let session = spawn(
            tmp.path(),
            "/bin/sh",
            &args,
            PathBuf::from("out"),
            None,
            None,
        )
        .unwrap();
        let (_, finished) = wait_finished(&session);
        match finished {
            BuildEvent::Finished {
                ok,
                cancelled,
                detail,
                ..
            } => {
                assert!(!ok);
                assert!(!cancelled);
                assert!(detail.contains("退出码 3"), "{detail}");
            }
            _ => unreachable!(),
        }

        let args = vec!["-c".to_string(), "sleep 30".to_string()];
        let session = spawn(
            tmp.path(),
            "/bin/sh",
            &args,
            PathBuf::from("out"),
            None,
            None,
        )
        .unwrap();
        thread::sleep(Duration::from_millis(120));
        session.cancel();
        let (_, finished) = wait_finished(&session);
        match finished {
            BuildEvent::Finished { ok, cancelled, .. } => {
                assert!(!ok);
                assert!(cancelled);
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn start_rejects_a_directory_without_a_checkout() {
        let tmp = tempfile::tempdir().unwrap();
        let err = start(tmp.path(), BoardId::Ch32v203).err().unwrap();
        assert!(err.contains("Cargo.toml"), "{err}");
    }
}
