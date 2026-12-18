# LibrePass 常用命令入口 —— `just` 列出全部 recipe
# 产品 GUI：just desktop（可先 export LIBREPASS_PASSPHRASE=...）；模拟器：just sim；跑测试：just test

set shell := ["bash", "-cu"]
set positional-arguments

root := justfile_directory()

# 默认：列出所有命令
default:
    @just --list

# ── 运行 GUI 模拟器（librepass-sim）────────────────────

# 启动 GUI 模拟器（debug）；Linux 默认自动尝试暴露虚拟 FIDO HID（无权限时只记日志继续）。
# 关闭窗口会收进系统托盘继续后台运行（托盘菜单 Show LibrePass / Quit LibrePass）。
# 参数透传：just sim --tcp 127.0.0.1:3210 --vault ./sim-vault.dat --no-hid
sim *args:
    cargo run -p librepass-sim -- "$@"

# 启动 GUI 模拟器（release 构建）；参数透传同上
simr *args:
    cargo run --release -p librepass-sim -- "$@"

# 启动 GUI 模拟器并同时开 CTAPHID-over-TCP 桥（默认端口 3210）；可改端口：just sim-tcp 3300
sim-tcp port="3210" *args:
    cargo run -p librepass-sim -- --tcp 127.0.0.1:{{port}} "$@"

# 用隔离的临时 vault 启动模拟器（不碰默认数据目录的 vault.dat）；参数透传
sim-fresh *args:
    cargo run -p librepass-sim -- --vault "${TMPDIR:-/tmp}/librepass-sim-vault.dat" "$@"

# 启动模拟器并暴露虚拟 FIDO HID 设备（Linux:/dev/uhid；需先装 udev 规则，见 just udev-install）
sim-hid *args:
    cargo run -p librepass-sim -- --hid "$@"

# ── 运行产品 GUI（librepass-desktop）────────────────────
# 需要先提供保险库口令：export LIBREPASS_PASSPHRASE=... 或 --passphrase
# 关闭窗口收进托盘继续后台运行；浏览器请求会弹出确认 / PIN 弹窗。

# 启动 LibrePass 产品 GUI（debug）；Linux 默认自动尝试暴露虚拟 FIDO HID
desktop *args:
    cargo run -p librepass-desktop -- "$@"

# 启动 LibrePass 产品 GUI（release 构建）
desktopr *args:
    cargo run --release -p librepass-desktop -- "$@"

# 用隔离的临时保险库启动产品 GUI
desktop-fresh *args:
    cargo run -p librepass-desktop -- --vault "${TMPDIR:-/tmp}/librepass-desktop-vault.dat" "$@"

# 启动产品 GUI 并开 CTAPHID-over-TCP 桥（默认端口 3210）
desktop-tcp port="3210" *args:
    cargo run -p librepass-desktop -- --tcp 127.0.0.1:{{port}} "$@"

# 启动产品 GUI 并显式暴露虚拟 FIDO HID 设备（Linux:/dev/uhid，失败退出；需 just udev-install）
desktop-hid *args:
    cargo run -p librepass-desktop -- --hid "$@"

# ── 运行 CLI（librepass）────────────────────────────────

# 运行 CLI 调试构建；参数透传：just cli demo、just cli list
cli *args:
    cargo run -p librepass-cli -- "$@"

# 自带的演示流程：注册 → 登录 → 验签（临时 vault）
demo:
    cargo run -p librepass-cli -- demo

# 常驻守护进程（TCP 传输，交互式确认）；可加参数：just daemon --listen 127.0.0.1:3210
daemon *args:
    cargo run -p librepass-cli -- run --transport tcp --presence ask "$@"

# 常驻守护进程（Linux /dev/uhid 虚拟 FIDO HID，交互式确认）；需先装 udev 规则
daemon-hid *args:
    cargo run -p librepass-cli -- run --transport hid --presence ask "$@"

# 安装 Linux udev 规则（需要 sudo）：授权 /dev/uhid 与虚拟设备生成的 /dev/hidraw*
udev-install:
    sudo cp packaging/linux/70-librepass.rules /etc/udev/rules.d/70-librepass.rules
    sudo udevadm control --reload-rules
    sudo udevadm trigger --subsystem-match=misc --subsystem-match=hidraw
    @echo "已安装；若刚加入 plugdev/uaccess，请重新登录会话后再运行 just sim-hid / just daemon-hid"

# ── 构建 ────────────────────────────────────────────────

# 构建整个 workspace
build:
    cargo build --workspace

# 构建 release 版产品 GUI、模拟器、CLI 与浏览器桥
build-release:
    cargo build --release -p librepass-desktop -p librepass-sim -p librepass-cli -p librepass-bridge

# 构建 Chrome native-messaging 桥（extensions/chrome 使用）
build-bridge:
    cargo build --release -p librepass-bridge

# 探测 LibrePass TCP 桥（默认 127.0.0.1:3210）；可加 --upstream HOST:PORT
bridge-check *args:
    cargo run -p librepass-bridge -- --check {{args}}

# ── 代码质量 ────────────────────────────────────────────

# 快速类型检查（整个 workspace，含测试目标）
check:
    cargo check --workspace --all-targets

# 跨平台类型检查：core/cli 对 Linux + 两种 Windows 目标，模拟器与产品 GUI 对 Windows(msvc)
# （GPUI 应用在 macOS 上交叉检查 Linux 需要交叉 C 工具链与系统库，故不在此列）
check-cross: check-linux check-sim-windows

# core + cli 对三个目标的类型检查（无需交叉链接器）
# 注意：librepass-vault（items 子命令与桌面保险箱）使用 bundled SQLite，需要目标平台的 C 编译器；
# 这里用 --no-default-features 跳过 items 特性以继续跨平台检查核心/通行密钥 CLI。
check-linux:
    cargo check -p librepass-core -p librepass-bridge -p librepass-cli --all-targets --target x86_64-unknown-linux-gnu --no-default-features
    cargo check -p librepass-core -p librepass-bridge -p librepass-cli --all-targets --target x86_64-pc-windows-msvc --no-default-features
    cargo check -p librepass-core -p librepass-bridge -p librepass-cli --all-targets --target x86_64-pc-windows-gnu --no-default-features

# 模拟器对 windows-msvc 的类型检查；macOS 上 GPUI 需要 llvm-rc（Homebrew llvm 提供）。
# 产品 GUI 现已依赖 librepass-vault（bundled SQLite），跨平台检查还需要目标 Windows C 工具链，
# 因此在具备该工具链的环境中单独运行 `cargo check -p librepass-desktop --target x86_64-pc-windows-msvc`。
check-sim-windows:
    #!/usr/bin/env bash
    set -euo pipefail
    if ! command -v llvm-rc >/dev/null 2>&1 && [ -d /opt/homebrew/opt/llvm/bin ]; then
        export PATH="/opt/homebrew/opt/llvm/bin:$PATH"
    fi
    cargo check -p librepass-sim --all-targets --target x86_64-pc-windows-msvc

# 只格式化本次改动/新增的 .rs 文件。
# 不要用 cargo fmt --all：仓库整体没按 rustfmt 排版，而且它会顺着 path 依赖把 ../librekey 一起格式化。
fmt:
    #!/usr/bin/env bash
    set -euo pipefail
    files=$( { git diff --name-only --diff-filter=ACMR HEAD -- '*.rs'; git ls-files -mo --exclude-standard -- '*.rs'; } | sort -u )
    if [ -z "$files" ]; then echo "没有改动的 .rs 文件"; exit 0; fi
    # 经标准输入逐个格式化：直接传文件名时 rustfmt 会顺着 mod 声明把整个 crate 都格式化
    for f in $files; do
        out=$(rustfmt --edition 2024 < "$f")
        printf '%s\n' "$out" > "$f"
    done
    echo "已格式化: $files"

# clippy（整个 workspace，全部目标）；可透传参数：just clippy -- -D warnings
clippy *args:
    cargo clippy --workspace --all-targets "$@"

# ── 测试 ────────────────────────────────────────────────

# 跑整个 workspace 的测试；可透传参数：just test -- --nocapture
test *args:
    cargo test --workspace "$@"

# 只跑模拟器测试（板级单测 + 键盘驱动的集成流程）；可透传参数：just test-sim -- --nocapture
test-sim *args:
    cargo test -p librepass-sim "$@"

# 只跑 core 的测试（vault / webauthn / TCP）
test-core *args:
    cargo test -p librepass-core "$@"

# 只跑产品 GUI 测试（纯函数单测 + 产品平台提示流程）；可透传参数
test-desktop *args:
    cargo test -p librepass-desktop "$@"

# 只跑条目保险箱 crate 测试（.zkv 兼容性夹具 + 存储/TOTP/口令生成）
test-vault *args:
    cargo test -p librepass-vault "$@"

# 只跑浏览器 native-messaging 桥测试（注册/登录端到端 + 错误映射 + 帧协议）
test-bridge *args:
    cargo test -p librepass-bridge "$@"

# ── 浏览器端到端：真实 Chrome ↔ /dev/uhid 虚拟设备 ↔ anycms-user ────────
# 需要：Linux、可写的 /dev/uhid（just udev-install）、Google Chrome/Chromium、Xvfb、xdotool、pnpm，
# 以及与本仓库并列的 anycms-user 检出（e2e/rp/Cargo.toml 里的相对路径）。详见 e2e/README.md。

# 构建 React 测试站点（e2e/web → e2e/web/dist）
e2e-web:
    cd e2e/web && pnpm install --frozen-lockfile && pnpm build

# 构建 Web 端的模拟 RP 后端（anycms-user + 静态站点；独立 cargo 项目 e2e/rp，不进本 workspace）
e2e-rp:
    cargo build --manifest-path e2e/rp/Cargo.toml

# 跑浏览器端到端测试：先构建测试站点与 RP，再用真实 Chrome 驱动 uhid 模拟器（用例串行执行）
e2e *args:
    just e2e-web
    just e2e-rp
    cargo test -p librepass-sim --features e2e --test e2e_uhid -- --test-threads=1 --nocapture {{args}}

# ── 清理 ────────────────────────────────────────────────

# 清理构建产物
clean:
    cargo clean