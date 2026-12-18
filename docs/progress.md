# LibrePass 开发进度记录

> 本文件按里程碑记录已完成的工作、验证方式与后续计划；详细设计见
> [design/product-gui.md](design/product-gui.md) 与 [design/sim-gui.md](design/sim-gui.md)，
> 架构细节见 [architecture.md](architecture.md)，平台差异见 [platforms.md](platforms.md)。

当前版本：`0.1.0`（workspace：`librepass-core` / `librepass-cli` /
`librepass-runtime` / `librepass-sim` / `librepass-desktop` /
`librepass-hardware`）。

## 进度总览

| 里程碑 | 状态 | 说明 |
|--------|------|------|
| M0 核心与 CLI | ✅ 完成 | 加密保险库、CTAP2 认证器、WebAuthn 注册/登录/验签、CLI、TCP 桥、Linux uhid、macOS IOHID |
| M1 模拟器（sim） | ✅ 完成 | GPUI 虚拟键盘 + OLED + LED + 控制台，复用 `librekey-core` 板级平台接口 |
| M1.1 Linux UHID 流程 | ✅ 完成 | `uhid_wire` 编解码、EVENT 处理、udev 规则、just 配方 |
| M1.2 模拟器托盘与自动 HID | ✅ 完成 | 托盘常驻、隐藏到托盘、Linux 默认尝试虚拟 HID |
| M1.3 模拟器交互打磨 | ✅ 完成 | 忙碌禁用、动态提示、传输状态 chip、全部凭据 + 复制、托盘 tooltip 状态 |
| M1.4 产品 GUI 设计 | ✅ 完成 | `docs/design/product-gui.md` + 主界面 / 认证弹窗高保真示意图 |
| M2 产品 GUI 骨架（desktop） | ✅ 完成 | `librepass-runtime` 抽离 + `librepass-desktop` 主窗口、凭据管理、弹窗、托盘、Linux 自动 HID |
| M2.1 文档与设计同步 | ✅ 完成 | 进度记录、sim UI 设计文档、统一设计 token / 托盘图标配色 |
| M3 产品化补齐 | ⏳ 待办 | 首次启动向导、口令解锁页、自动锁定、设置项持久化、浅色主题与 i18n |
| M4 跨平台浏览器接入 | ⏳ 待办 | Windows/macOS 浏览器扩展桥（无虚拟 HID 授权时） |
| M5 硬化与分发 | ⏳ 待办 | 签名/公证打包、VHF 驱动评估、模糊测试与零化审计 |

## 里程碑明细

### M0 核心、CLI 与主机传输（`62050b1`、`abed4e7`）

- `librepass-core`：AES-256-GCM 保险库（PBKDF2-HMAC-SHA256 100 000 次、原子提交、
  Unix `0600`、重置擦除）、`Device` 通用平台封装、WebAuthn 注册/登录/多凭据断言、
  RP 策略校验（challenge/origin/rpIdHash/UP/UV/signCount/ES256 签名）。
- `librepass-cli`：`register / login / verify-assertion / list / info / remove /
  reset / vault / pin / doctor / run / demo`；onboard PIN 终端提示。
- 传输：CTAPHID-over-TCP、Linux `/dev/uhid`、macOS `IOHIDUserDevice`（需 Apple
  entitlement）；Windows 明确 `Unsupported` + TCP 回退。
- 测试：vault 8、WebAuthn/UV 等 14、TCP 3、CLI 端到端 2、UHID wire 9。

### M1 模拟器 `librepass-sim`（`47c0013`、`1192aaa`、`200d7b0`、`f31c0dd`）

- 板级平台从 LibreKey 固件移植：4×3 键盘（消抖/长按 700 ms/长按菜单）、
  128×64 SSD1306 帧缓冲（3× 绘制）、LED 状态、toast、onboard PIN 输入。
- 控制台：WebAuthn 操作表单、RP 侧验签结果、凭据列表、活动日志；
  暗色主题 + 常显滚动条。
- 交互：鼠标/电脑键盘按键、按键高亮与长按进度条、LED 闪烁动画。

### M1.1 Linux UHID 流程（`6b9901e`）

- 纯编解码模块 `transport::hid::uhid_wire`（9 个跨平台单测，不依赖 Linux 内核）。
- `hid_linux`：CREATE2（name/phys/uniq/descriptor/VID/PID）、OUTPUT_REPORT 校验、
  短读补零、GET_REPORT/SET_REPORT 回 EIO、ENODEV/POLLHUP 处理。
- `hid::serve` 对标 `tcp::serve`；`librepass-sim --hid`、`librepass run --transport hid`。
- `packaging/linux/70-librepass.rules` + `just udev-install`；`just sim-hid`、`daemon-hid`。

### M1.2 托盘常驻与自动 HID（`9b82173`）

- 新增 `tray.rs`（`tray-icon` 0.28；Linux 用 `ksni`，无 GTK）：Show / Quit 菜单、
  左键单击显示窗口、tooltip、钥匙孔图标（macOS 模板图标）。
- `SimView` 由 GPUI 全局保活；关窗 → `hide_to_tray`（macOS `ActivationPolicy::Accessory`
  + `remove_window`）；托盘 Show 复用同一 `Entity` 重开窗口。
- Linux 默认尝试虚拟 HID（可选模式失败只记日志），新增 `--no-hid`。

### M1.3 模拟器交互打磨（`145db0f`）

- 忙碌状态：OLED 显示 Touch/PIN 提示或操作刚入队时，按钮与 UV 开关禁用，
  显示 `WAITING FOR KEYPAD` / `BUSY` 徽章与横幅，提示文字随状态动态变化。
- clientPIN 模式下禁用 Change PIN；忙碌时点击给出日志提示。
- 状态 chip 新增 `TCP bridge`；设备卡片副标题按 PIN 模式/HID 状态动态显示。
- Passkeys 列表改为显示全部（最新在前），每条可复制凭据 ID（剪贴板 + 日志）与删除。
- 托盘 tooltip 追加实时设备状态（等待按键 / 忙碌）。

### M1.4 产品 GUI 设计（`9bb690b`）

- `docs/design/product-gui.md`：产品定位、信息架构、主界面三栏布局、认证确认/PIN 弹窗、
  首次启动向导、解锁页、安全/活动/设置/托盘设计、状态矩阵、视觉 token、技术映射与分期。
- 两张高保真示意图：通行密钥主界面、认证确认弹窗。

### M2 产品 GUI 骨架 `librepass-desktop`（`e85bb2b`）

- **`librepass-runtime`（新 crate）**：从 sim 抽离设备线程、命令/事件通道、WebAuthn
  流程与 RP 验签、保险库持久化、TCP/虚拟 HID 传输；`DevicePlatform` 平台接口
  （`idle` / `take_host_event` / `change_pin_refused`）。`librepass-sim` 变为薄封装。
- **`librepass-desktop`（新产品 GUI，二进制 `librepass-desktop`）**：
  - 顶部栏：品牌、已解锁、安全密钥通道（`linux-uhid` / 未连接浏览器）、TCP 桥、设置；
  - 侧边栏：概览 / 通行密钥 / 活动记录 / 安全 / 设置；
  - 通行密钥页：搜索过滤（域名/用户名）、列表（头像、标签、选中态）、详情面板
    （凭据 ID 省略显示+复制、ES256、可发现/仅本设备、credProtect、签名计数）、
    删除二次确认；
  - 认证确认弹窗与 PIN 弹窗：由 `ProductPlatform` + `PresenceSignal` 驱动，
    窗口隐藏在托盘时自动拉回前台；Enter 允许 / Esc 拒绝，PIN 支持数字键、退格、回车；
  - 安全页：PIN 方案/重试次数、修改 PIN（onboard 模式且无待处理弹窗时可用）、传输状态；
  - 活动记录：最近 200 条日志时间线；设置页：保险库路径、版本、退出；
  - 托盘：打开 LibrePass / 退出 LibrePass，tooltip 带凭据数、通道与待确认状态；
  - Linux 默认自动虚拟 HID，支持 `--tcp`、`--hid`、`--no-hid`、`--client-pin`。
- **测试**：runtime 3、desktop 单测 7（过滤/短 ID/首字母/PIN 标题/触控文案 + tray 3）、
  产品平台集成流程 2（onboard PIN 注册→登录→删除并持久化、拒绝触控取消流程）。
- **justfile**：`desktop`、`desktopr`、`desktop-fresh`、`desktop-tcp`、`desktop-hid`、
  `test-desktop`；`check-cross` 纳入 desktop（Windows msvc）。

### M2.1 文档与设计同步（本次）

- 新增本进度记录 `docs/progress.md`。
- 新增 `docs/design/sim-gui.md`：模拟器 UI 设计文档（布局、组件、键盘映射、
  状态与交互、视觉规范、与产品 GUI 的关系）。
- 统一设计 token：模拟器与产品 GUI 共用同一套深色色板（`BG #0B0F14`、
  `SURFACE #121821`、`CARD #161D27`、`BORDER #243041`、`ACCENT #63D2FF` 等），
  托盘图标统一为 `#63D2FF`；模拟器控制台/卡片/chip 使用同一套卡片与描边色。
- 文档交叉链接：README、architecture、platforms、roadmap 与设计文档互引。

## 验证状态（截至本次提交）

| 检查 | 结果 |
|------|------|
| `cargo test --workspace` | 全绿：core/cli/runtime/sim/desktop 全部通过 |
| `just check-cross` | 通过：core/cli 三目标（Linux + Windows msvc/gnu）；sim/desktop Windows msvc |
| `just check` | 通过 |
| `cargo build -p librepass-desktop` | 通过（macOS 本机链接） |
| `tray-icon` Linux `ksni` | `cargo check -p tray-icon --target x86_64-unknown-linux-gnu` 通过 |
| Linux 真机 Chrome 枚举 | 待用户在 Linux 桌面手动验证（需 `just udev-install`） |
| GUI 交互/弹窗/托盘点击 | 待用户手动验收（按约定助手不代点 GUI） |

## 近期计划（按优先级）

1. **M3 首次启动与锁定**：无口令时进入首次启动向导（创建保险库 → 设置设备 PIN →
   接入浏览器）；口令解锁页；自动锁定（5/15/30/60 分钟、锁屏/休眠立即锁定）与
   `锁定` 托盘菜单。
2. **M3 设置持久化**：关闭行为、语言（中/英）、通知开关、开机自启、数据目录打开。
3. **M4 浏览器扩展桥**：本地回环/native messaging 协议 + 浏览器扩展拦截
   `navigator.credentials`，覆盖 Windows 与无虚拟 HID 授权的 macOS。
4. **签名与分发**：macOS 申请 `com.apple.developer.hid.virtual.device` 并公证；
   Linux AppImage/deb + udev 规则随包；Windows 安装包与开机自启。
5. **测试补强**：desktop 弹窗驱动的 GPUI 无头测试、TOCTOU/并发传输压力测试、
   保险库头部解析与 CBOR 模糊测试。

## 已知限制

见 [roadmap.md](roadmap.md#limitations)。当前重点：GUI 口令仍通过环境变量/参数提供
（解锁页在 M3）；clientPIN 主机侧协议未实现（可用 onboard PIN 或触摸确认）；
Windows 无虚拟 HID；macOS 虚拟 HID 需 Apple entitlement；托盘与弹窗交互需桌面手动验收。
## M2.2 条目保险箱：整合 zkv（2026-12-17）

- **新 crate `crates/librepass-vault`**（zkv 0.3.1 存储核心移植，MIT）：
  `crypto`（Argon2id 64 MiB/t=3/p=4 + XChaCha20-Poly1305）、`vault`（`ZKV1` 头部
  58 字节、创建/解锁/保存/改口令）、`db`（内存 SQLite + FTS5 + 旧 schema 迁移）、
  `model`（`Item`/`Field`/`FieldKind` + 8 个内置模板）、`store`/`search`、`totp`
  （RFC 6238）、`clipboard`（20 s 自动清空）、`password`（CSPRNG 生成）、
  `otpauth`（`otpauth://` 解析）、`session::Vault`（解锁一次复用密钥、条目 CRUD
  自动落盘、`export_json`/`import_json`、`change_passphrase`）。TUI/agent 未移植。
- **`.zkv` 格式双向兼容**：`tests/fixtures/zkv-0.3.1-vault.zkv`（上游 zkv 0.3.1 CLI
  生成：password+otpauth / note / card）可被直接打开；`ZKV_BIN=<zkv 路径>` 时
  `upstream_zkv_reads_our_vault` 让上游 `zkv ls --json` 读取 LibrePass 写出的库（已验证通过）。
- **桌面端 `librepass-desktop`**：侧边栏新增「保险箱」页（`src/ui/vault_page/` 模块目录）：
  与通行密钥共用主口令的解锁/创建卡片；模板筛选 chips + FTS 搜索；条目列表与详情
  （Secret 掩码/显示/复制、20 s 剪贴板清空、实时 TOTP 与倒计时、收藏、删除确认）；
  模板选择弹窗（8 个模板）；单行编辑器（Tab 切换、Enter 保存、Esc 取消、自动生成
  20 位密码、otpauth 链接归一化为 Base32、非法 TOTP 拒绝保存）。新增
  `--items-vault PATH`（默认 `vault.dat` 同目录 `items.zkv`），设置页展示两个路径。
- **CLI `librepass items …`**（`librepass-cli` 默认特性 `items`，`--no-default-features`
  可关闭以保留无 C 工具链的交叉检查）：`init/ls/get/otp/add/rm/export/import/gen`。
- **配置**：`librepass-core::config::items_vault_path` / `ITEMS_VAULT_FILE_NAME`。
- **文档**：新增 `docs/design/vault-integration.md`；同步 README、architecture
  （新增 items.zkv 头部格式与构建约束）、roadmap。
- **测试**：`librepass-vault` 72 单测 + 6 集成测试（上游夹具、搜索/错误口令、落盘往返、
  删除/收藏/导入导出/改口令、otpauth、上游互读）；`librepass-desktop` 新增 3 个
  保险箱页逻辑测试（页面单测共 12，产品流程 2 通过）；`librepass-cli` 新增
  `tests/items_cli.rs` 2 个端到端测试；`just fmt`、`cargo clippy -p librepass-vault
  --all-targets -- -D warnings` 通过；`just check-cross` 通过（CLI 用 `--no-default-features`，
  sim 单独检查；desktop Windows 检查需要目标 C 工具链，见 known limitations）。
- **后续适配（同日）**：sibling `../librekey` 提交 `925a5de`（CTAP 2.1 全覆盖 + 标准
  CTAPHID 帧）后，原有 5 个 `webauthn` 失败已全部修复，见下方适配条目。

## M2.2 适配 librekey `925a5de` + vault_page 拆分（2026-12-17）

- **librekey 适配**（`925a5de`：CTAP 2.1 + 标准 CTAPHID 帧）：
  - `librepass-core/src/device.rs`：`frame_message` 直接输出标准帧（初始包 `0x80|cmd`，
    续包 7-bit seq）；`transact` 按 bit7 判断初始包；`Device::init` 载荷收紧为 8 字节
    nonce；删除 `translate_report` 位翻转层；`transport/tcp.rs`、`transport/hid/mod.rs`
    同步去掉该调用。
  - `librepass-core/tests/webauthn.rs`：attestation `fmt` 改为 `packed`；剩余 resident
    凭据数量改用 `librekey_core::state::MAX_CREDENTIALS`（8，`MAX_STATE_LEN` 3328）；
    getInfo `versions` 首项 `FIDO_2_1`；`login_all` 按全局签名计数器语义断言增量
    （第二轮每条凭据 `delta = after.len()`）。
  - `crates/librepass-sim/tests/sim_flow.rs`：帧不再翻转位、INIT 载荷为 8 字节 nonce、
    `fmt == "packed"`；凭据状态断言改为复用登录日志等待期间已收到的状态快照
    （全局计数器下断言前后状态相同，`publish_status` 不再重复发事件）。
  - 文档：README / architecture 同步 CTAP 2.1、标准 CTAPHID 帧、`LKS3`、8 凭据、
    packed self-attestation 与全局签名计数器。
- **`vault_page` 重构**：`librepass-desktop/src/ui/vault_page.rs`（约 2120 行）拆分为
  `ui/vault_page/{mod,labels,tests}.rs` + `render/{mod,detail,modals,editor}.rs`，
  按“状态/按键逻辑、标签与筛选、渲染子视图”分层，不改变行为。
- **测试**：`cargo test --workspace` 全通过；`just fmt` 已执行。

## M2.3 浏览器扩展 + native bridge（2026-12-17）

- **`librepass-core`**：
  - 新增 `transport::tcp::TcpDevice`（CTAPHID-over-TCP 客户端：标准 64 字节帧、
    INIT/通道分配、keepalive 跳过、响应重组、`get_info`），实现新的
    `webauthn::Ctap2Channel` trait；`webauthn::{register, login, login_all}`
    改为对 `Ctap2Channel` 泛型（`Device` 与 `TcpDevice` 共用同一套仪式代码）。
  - 修复 `attestationObject` 格式：`register` 现在把 CTAP2 makeCredential 响应
    （整数键 1/2/3）转换为 WebAuthn 文本键 `fmt`/`authData`/`attStmt`
    （`ctap_to_attestation_object`）；`parse_attestation_object` 同时兼容两种键，
    `strip_attestation_to_none` 支持文本键；`cbor::Value::write_cbor` 增加 CBOR 编码。
- **新 crate `crates/librepass-bridge`**（`librepass-bridge` 二进制 + 库）：
  - Chrome native messaging（4 字节本机字节序长度 + JSON）宿主；`Bridge::handle`
    支持 `create` / `get` / `status`，校验 origin（HTTPS 或 localhost）与 rpId
    后缀、challenge、ES256、userId，映射 `userVerification`/residentKey；
    CTAP 错误映射为 `InvalidStateError` / `NotAllowedError` / `NotSupportedError` /
    `SecurityError` / `TypeError`；`attestation: none/indirect` 返回匿名 `none`，
    `direct` 返回 packed 自证；默认上游 `127.0.0.1:3210`（`LIBREPASS_TCP_ADDR` 可覆盖），
    `--check` 可直接探测上游。
- **`extensions/chrome`**（MV3 扩展，固定扩展 ID `fohgmgfafmljgljflabfglmjihfkedbc`）：
  - `page-shim.js`（MAIN world）：仅拦截 `publicKey` 的
    `navigator.credentials.create/get`，序列化 options，构造
    `PublicKeyCredential` / `AuthenticatorAttestationResponse` /
    `AuthenticatorAssertionResponse`（含 `toJSON`、`getTransports` 等），其他凭据类型
    回退原生；`isConditionalMediationAvailable()` 返回 false。
  - `content.js`（隔离世界）：用真实 `location.origin` 覆盖 options.origin；
    `background.js`：native messaging 端口复用、并发请求 ID 重映射、断连清理；
    `popup.html/js/css`：显示桥接状态与上游地址。
  - 安装脚本 `install-native-host.sh`（macOS/Linux，检测 Chrome/Chromium/Edge/Brave）
    与 `install-native-host.ps1`（Windows，写 manifest 与注册表），README 说明完整流程。
- **测试**：`cargo test -p librepass-bridge` 6 个端到端测试（注册→验签、allowList 与
  discoverable 登录、`InvalidStateError`、`direct` packed、选项校验、native 帧往返）；
  `node extensions/chrome/tests/shim_smoke.mjs` 通过；`cargo test --workspace` 全通过。
- **文档**：新增 `extensions/chrome/README.md`；更新 README、platforms（浏览器扩展桥
  为 macOS/Windows 免签名路径）、architecture、progress；`justfile` 增加
  `build-bridge` / `test-bridge`，`build-release` 含 `librepass-bridge`，`check-linux`
  一并检查 bridge。

## M2.4 LibreKey 硬件设备页（上位机，2026-12-17）

- **新 crate `crates/librepass-hardware`**（无 UI 依赖，22 项单测）：
  - `catalog`：9 款固件目标（CH32V203、ESP32-C2/C3/C5/C6/C61/H2、STM32F411、RP2040）的
    显示名、传输/板载 UI、Cargo 包名、ELF 文件名、target triple、librekey `just` 构建配方
    与烧录方式（`ProbeRs { chip, wlink_fallback }` / `EspFlash { chip, partition_table }`）。
  - `tools`：在 `PATH` 中探测 `probe-rs` / `espflash` / `wlink`（Unix 校验可执行位、
    Windows 支持 `PATHEXT`），未安装时给出对应的 `cargo install` 命令。
  - `artifacts`：在 librekey 工程中定位固件 ELF——优先最新 `dist/librekey-*/`，
    其次 `target/<triple>/release/`、`target/release/`；`resolve_root` 依次取
    `--librekey-root`、`LIBREKEY_ROOT`、`../librekey`。
  - `flash`：按板卡构建烧录步骤（probe-rs download+reset、CH32V203 缺 probe-rs 回退
    `wlink flash`、espflash 带分区表与可选 `--port`），后台线程顺序执行并逐行转发
    stdout/stderr（按 `\n`/`\r` 切分，适合进度条输出），支持取消/杀进程与退出码报告。
  - `serial`：基于 `serialport`（关闭默认 libudev 特性）枚举串口（USB 优先，标签含
    VID:PID/产品名），按 100 ms 超时轮询读取并按行输出，支持停止与错误上报。
- **`librepass-desktop`“硬件设备”页**（侧边栏位于“安全”和“设置”之间）：
  工程与工具卡片（刷新）、9 款固件目标卡片（产物路径/大小/时间、缺失时显示构建配方、
  工具 pill、烧录按钮/烧录中态）、烧录日志控制台（状态/取消/清空，按行着色）、
  串口监视卡片（当时为端口与波特率选择）。ESP32 烧录前自动停止
  占用该串口的监视；接入现有 16 ms UI pump（排空后台通道、每 2.5 s 刷新硬件状态、
  4 s 自动收起提示）。CLI 新增 `--librekey-root PATH`（env `LIBREKEY_ROOT`）。
- **测试**：`cargo test --workspace` 全通过（`librepass-hardware` 22 项、桌面 15+2 项，
  含模拟 `probe-rs`/`espflash` 的真实子进程流式输出与失败退出码测试）；`cargo build -p
  librepass-desktop` 通过，`--help` 显示新参数。GUI 与真实板卡烧录由用户手动验收。
- **文档**：README（特性、硬件设备页说明、CLI 参数）、`docs/design/product-gui.md`
  （导航树 + 5.8 硬件设备）、本进度记录。

### M2.4.1 烧录引擎改为 crate 内嵌（同日）

把 M2.4 的“外部 CLI 子进程”方案替换为进程内库依赖，用户机器无需安装任何烧录工具：

- **`librepass-hardware` 依赖**：`probe-rs = "0.32"`（`default-features = false,
  features = ["builtin-targets", "builtin-formats"]`，纯 Rust `nusb` 驱动 USB，
  内置 WCH-Link / ST-Link / CMSIS-DAP / J-Link 与 CH32V203RBT6 / STM32F411CEUx /
  RP2040 目标）、`espflash = "4.7"`（`default-features = false, features =
  ["serialport"]`）。不再依赖 `wlink`（probe-rs 已原生支持 WCH-Link）。
- **`tools`**：改为 `embedded_engines()`（内置引擎名/版本/能力）与
  `list_debug_probes()`（用 probe-rs 的 `Lister` 枚举 USB 调试探针，只枚举不打开）。
  旧的 `PATH` 探测、`ToolSet`、`install_hint` 全部移除。
- **`flash`**：`FlashMethod::ProbeRs { chip }`（去掉 `wlink_fallback`）走
  `Session::auto_attach(chip)` → `download_file_with_options`（ELF loader，校验开启，
  `FlashProgress` 映射为 回填/擦除/写入/校验 中文进度行，250 ms 节流）→ `core(0).reset()`；
  `EspFlash { chip, partition_table }` 走 `serialport::open_native` → `Connection::new`
  → `Flasher::connect` → `IdfBootloaderFormat::new`（带 librekey 分区表）→
  `load_image_to_flash`（`ProgressCallbacks` 按 ~10% 转发 → 校验 → 自动复位）。
  `validate()` 预先检查 ELF、分区表与 ESP32 所需串口；事件流仍为 `Step/Line/Finished`，
  取消为协作式（库调用不可中断，仅在阶段间生效）。espflash 路径把 `UsbPortInfo` 补上
  了 `interface: None`（由 espflash 的 serialport 特性集启用）。
- **桌面“硬件设备”页**：卡片改为“工程与引擎”——显示内置引擎 pill 与能力说明、
  USB 调试探针列表；板卡行的引擎 pill 固定为 `probe-rs（内置）` / `espflash（内置）`，
  不可烧录的原因只剩“固件未构建”和“ESP32 未选串口”；烧录日志首行显示内置引擎与产物路径。
- **测试**：`librepass-hardware` 18 项单测（新增 ESP 芯片映射、`validate` 缺 ELF/分区表/
  串口用例、进度标签、探针枚举不 panic；移除子进程模拟测试）；`cargo test --workspace`
  全通过，`cargo check --workspace --all-targets` 通过。

### M2.4.2 硬件设备页 UI/UX 全面重做（同日）

原页面是单列卡片堆叠、9 行同质文字加小按钮，层级与反馈都很弱。重做为主从分栏
（IDE 风格，无新增依赖）：

- **结构**：顶部标题 + 说明 + 刷新；左栏 340px 独立滚动（状态概览 2×2 指标卡、
  固件目标列表、工程与工具链），右栏独立滚动（串口监视 → 板卡详情 → 烧录日志；
  串口信息与端口选择放在右栏顶部，进入页面即可见）。
- **选中模型**：`HardwarePage` 新增 `selected: Option<BoardId>`（默认优先选已构建
  固件的板卡）；目标行整行可点、悬停与选中高亮，带状态圆点与状态词（就绪 / 未构建 /
  烧录中 / 已烧录）。
- **板卡详情**：大标题 + 家族/状态 pill + 主 CTA（烧录固件 / 重新烧录 / 烧录中…，
  禁用态填充灰）+ 条件显示的取消按钮；ESP32 显示当前串口或“需要先选择串口”；
  四格元信息（烧录引擎 / 目标芯片 / Rust 目标 / 固件包）；固件产物块（路径、大小、
  构建时间或构建配方）。
- **烧录进度**：从 `FlashEvent` 解析步骤与百分比（`parse_percent` 纯函数）并累计
  已用时；详情卡内显示细进度条（`relative()` 自适应宽度）、步骤 x/y、百分比与
  成功/失败着色；完成态记录 `last_flashed` 供行与按钮反馈。
- **视觉统一**：Tone 枚举统一 pill 配色；面板标题加 3px 强调条；日志/串口状态点 +
  文案；空控制台居中提示；所有改动集中在 `ui/hardware_page/mod.rs`，4 项页面单测 + 全部
  桌面测试通过，`cargo build -p librepass-desktop` 通过。GUI 由用户手动验收。
- **串口区调整**（第二轮反馈）：串口监视固定在右栏最上方；串口设备改为列出全部端口的
  可滚动单选列表（最大高 132px，USB 端口带 pill，超过 4 个提示可滚动）；移除波特率
  选择，固定 115200（由 librekey 固件决定），界面标注“由固件固定”。

### M2.4.3 上位机能力优化（同日）

- **串口控制台增强**：进入串口日志的每行加相对连接时刻的时间戳（`mm:ss`）并剥离
  ANSI 转义序列（`strip_ansi` / `format_offset` 纯函数 + 单测）；日志上限 400 → 2000 行，
  标题栏显示行数；新增“暂停/继续”（暂停时后台会话保留、恢复后追平）、“复制”到剪贴板。
- **烧录增强**：烧录日志上限 2000 行并显示行数、新增“复制”；新增“最近烧录”记录
  （最近 8 次：板卡、成功/失败、耗时、产物文件名或错误信息），结束事件时写入。
- **探针信息**：`list_debug_probes` 在标识与 VID:PID 后追加序列号（若有）。
- **兼容上游改动**：`../librekey` 的 `librekey-core` 将 `Platform` 拆分为
  `Rng + UiPlatform`，同步把 `librepass-core` 的 `DesktopPlatform` 与桌面端
  `ProductPlatform` 改为分别实现这两个 trait。
- **测试**：`librepass-hardware` 18 项、桌面 18+2 项全部通过。

### M2.4.4 设备信息与验收向导（同日）

- **`librepass-hardware/src/diagnose.rs`**（新模块）：`expected_usb(BoardId)` 给出各板卡
  预期 USB 身份（CH32V203 / STM32F411 → `1209:0002` FIDO HID；RP2040 → `1209:0003`；
  六款 ESP32 USB Serial/JTAG → `303a:1001`；ESP32-C2 经 UART 桥接无原生 USB）；
  `usb_devices(board)` 用 `nusb` 枚举并匹配，返回产品名/序列号/接口类别；
  `read_device_info(board)` 用内嵌 `probe-rs` 会话读取目标名、内核数量与类型、内核状态
  （中文映射）与出厂 UID（STM32F411 `0x1FFF_7A10`、CH32V203 `0x1FFF_F7E8`，3×u32）。
  新增依赖 `nusb = "0.2"`；4 项单测，`librepass-hardware` 共 22 项通过。
- **桌面“诊断与验收”卡片**（`render_main` 中位于板卡详情与烧录日志之间）：芯片信息块
  （“读取芯片信息”按钮 → 后台线程 + channel，`tick` 轮询结果；ESP32 提示走串口控制台）；
  5 项 bring-up 验收清单（固件产物 / 烧录成功 / USB 枚举 / 芯片信息或串口输出 / 板载功能，
  带 ✓ ✗ • 三态与详情）；“标记板载功能通过/撤销”；“复制验收报告”导出 Markdown。
- **测试**：桌面 19+2 项、`librepass-hardware` 22 项全部通过（新增
  `bring_up_report_lists_checks_and_chip_info`）。


### M2.4.5 固件构建集成（同日）

- **`librepass-hardware/src/build.rs`**（新模块）：`plan(spec)` 生成与 librekey `just`
  配方等价的 `cargo build` 参数（CH32/STM32/RP 直接构建；ESP32 追加
  `--no-default-features --features <chip>` 并把共享的 `librekey-esp32` 复制为
  `librekey-esp32c2/.../c6`）；`start(root, board)` 后台线程流式读取 stdout/stderr，
  发送 `BuildEvent::Line` 与 `Finished { ok, cancelled, secs, detail }`；`cancel()`
  标记取消并杀掉 cargo 进程。5 项单测（参数、成功/复制、失败、取消、无效工程目录）。
- **产物查找修复**：`find_artifact` 在 `target/<triple>/release` 下同时查找打包名
  （`librekey-*.elf`）与 cargo 实际裸二进制名；修复未 `just package` 时已构建固件
  仍显示“未构建”的问题。
- **板卡目录修正**：`build_recipe` 去掉多余的 `just ` 前缀（界面不再出现 “just just”），
  ESP32 配方更正为 `build-esp32c2/c3/c5/c6/c61/h2`。
- **桌面集成**：板卡详情新增“构建固件 / 重新构建”与“停止构建”，构建与烧录互斥；
  右栏底部新增“构建日志”卡片（状态点、行数、复制、清空、已编译 crate 数与耗时），
  完成后自动 `refresh()` 刷新产物与验收清单，并弹出完成提示。`start_build` 记录
  `$ cargo build ...` 命令行到日志。
- **实测**：在 `../librekey` 实际执行 GUI 使用的 CH32V203 与 ESP32-C6 构建命令均成功
  （增量 2.8s / 6.5s），产物可被 `find_artifact` 找到。
- **测试**：`librepass-hardware` 27 项、桌面 19+2 项全部通过。


### M2.4.6 工程环境自检（Doctor，同日）

- **`librepass-hardware/src/doctor.rs`**（新模块）：`check(root)` 只读检查 LibreKey 工程
  （`Cargo.toml` 版本、`.git/HEAD` 短 commit，支持 loose ref / 分离头 / packed-refs）、
  `rustc`/`cargo`/`just`（`find_tool` 同时查 `PATH` 与 `~/.cargo/bin`，解决 macOS 从
  Finder 启动 GUI 找不到 cargo 的问题）、四个固件构建目标（优先
  `rustup target list --installed`，缺失时扫描 `<sysroot>/lib/rustlib`）、ESP32 分区表；
  `DoctorReport::{ready, missing_count, install_command, identity, report_lines}`。
  5 项单测，`librepass-hardware` 共 32 项通过。
- **构建走同一个 cargo 解析**：`build::start` 改用 `doctor::find_tool("cargo")`。
- **桌面侧栏“环境自检”卡片**（固件目标下方）：状态 pill（全部就绪 / 缺少 N 项）+
  “重检”按钮；逐项 ✓/✗/• 行（构建目标用等宽字体 + 已安装/未安装，缺失时显示可复制的
  `rustup target add ...`）；底部汇总修复命令与“复制”；后台线程 + channel，`tick`
  轮询结果；顶栏“刷新”同步重检。验收报告追加“## 环境自检”一节。
- **测试**：桌面 19+2 项、`librepass-hardware` 32 项全部通过。


### M2.4.7 认证器管理与 BLE 配对（同日）

- **`librepass-hardware/src/manage.rs`**（新模块）：无外部 CLI 的 CTAP2 管理客户端。
  CBOR 解析/编码复用 `librekey-core::cbor`，自实现 CTAPHID 分帧（INIT / CBOR，
  广播 CID 与服务端分片拼包，忽略 KEEPALIVE）、`Transport` trait 与基于 `hidapi`
  的 `HidTransport`（64 字节报告前导 `0x00`）。`list_fido_devices()` 过滤 usage page
  `0xF1D0` / usage `0x01`；`CtapClient` 提供 `info`、`pin_retries`、`set_pin`、
  `change_pin`、`toggle_always_uv`、`set_min_pin_length`；PIN/UV Auth Protocol 1
  走 ECDH P-256 + HKDF 协商共享密钥、AES-256-CBC 零 IV、`pinUvAuthParam` 为
  HMAC-SHA-256 截断 16 字节（authenticatorConfig 前缀 `0xFF*32 || 0x0D || subCmd`）。
  `read_status` / `run_action` 返回刷新后的 `DeviceStatus`。6 项单测，其中
  `virtual_authenticator_full_pin_and_config_lifecycle` 用 `librekey-core` 内存认证器
  端到端覆盖 GetInfo → 设置 PIN → PIN 重试 → 修改 PIN → 切换 alwaysUv → 设置最小
  PIN 长度与强制修改（此前 `authenticatorConfig` 返回 `0x12` 的根因是 CBOR map
  头与实际键数不一致，已修复）。
- **`librepass-hardware/src/ble.rs`**（新模块）+ **串口写入**：ESP32 广播名映射
  （`LibreKey-C2/C3/C5/C6/C61/H2`）、6 位 Passkey 校验、串口控制台行解析为
  `BleEvent`（发现窗口 / 广播启停 / 配对码提示与重输 / 超时 / 取消 / 主机连接 /
  配对完成与失败 / 断开 / 认证器重置清除绑定）；`SerialSession::write` 通过
  `try_clone` 的独立写句柄向串口写入数据并 flush。
- **macOS IOKit 并发修复**：`hidapi` 的 `hid_enumerate` 与 `serialport` /
  `probe-rs` 的 IOKit 枚举并发会在 macOS 抛 Objective-C 异常导致进程中止（并行测试
  稳定复现）。`librepass-hardware` 新增进程级 `lock_hardware_enum()`，串行化
  `list_ports`、`list_debug_probes`、`usb_devices`、`list_fido_devices` 与
  `HidTransport::open`；桌面端在烧录或认证器操作进行中暂停周期性刷新与重扫。
- **桌面“硬件设备”页**：右栏“串口监视”下方新增“认证器管理”卡片（FIDO HID 设备
  列表与选择、扫描/读取状态、固件版本/协议/传输/选项/最小 PIN/常驻凭据/PIN 重试
  状态块、当前 PIN 与新 PIN 掩码输入、设置/修改 PIN、alwaysUv 开关、最小 PIN 长度
  与强制修改开关、内联错误提示）和“BLE 配对”卡片（阶段 pill、60 秒发现窗口倒计时
  与进度条、广播名提示、6 位配对码输入与经串口发送、步骤说明、最近事件与时间）。
  `AppView::on_key_down` 将硬件页按键转交 `HardwarePage::handle_key`（Esc / Enter /
  Backspace / 可打印 ASCII，按字段限制长度；配对码提示时自动聚焦）。
  `manage_ui.rs` 新增 3 项状态机/倒计时单测。
- **兼容性修复**：`librepass-sim` 的 `SimPlatform` 适配兄弟项目 `librekey-core`
  的 `Rng + UiPlatform` trait 拆分（工作区检查恢复通过）。
- **测试**：`cargo test --workspace` 全部通过（`librepass-hardware` 41 项、桌面 22 项、
  sim/core/cli/bridge 等全部通过）；并行桌面测试连续 8 次通过。BLE 配对与认证器
  真实硬件验收待用户插板测试。


### M2.4.8 修复旧版 vault 快照导致桌面启动失败（同日）

- **现象**：`just desktop` 报
  `librepass-desktop: protocol error: cannot enable onboard PIN mode: Processing`。
- **根因**：兄弟项目 `librekey-core` 的持久化状态布局升级到 `LKS5`，本机原有
  `~/Library/Application Support/librepass/vault.dat` 仍是旧版 `LKS4` 快照；
  `State::load` 将旧版视为 `Corrupt`，引擎进入 `state_corrupt` 锁定态，随后
  `set_uv_mode(true)` 返回 `CtapError::Processing`，桌面端直接退出。
- **修复**：`FileStorage::has_legacy_snapshot` / `reset_legacy_snapshot` 识别
  `LKS<n> != STATE_MAGIC` 的旧快照，按固件“格式升级清空旧状态”的策略清空并保持
  原加密设置（口令/盐/密钥不变）持久化空快照；`Runtime::spawn` 启动时自动迁移并在
  活动日志提示“旧版认证器状态快照已重置”。若当前格式快照真正损坏，则不再阻止启动：
  记录告警并停留在 clientPIN 模式。
- **验证**：新增运行时回归测试 `legacy_vault_snapshot_is_reset_instead_of_fatal`；
  用本机旧 `vault.dat` 副本启动桌面端进程保持运行且文件内已写入 `LKS5` 新快照。

### M2.4.9 排查 ESP32-C3 烧录失败并增强 espflash 连接兜底（同日）

- **现象**：用户插入 ESP32-C3 开发板后烧录失败，桌面端报
  `The bootloader returned an error`。只读诊断确认端口、固件产物、
  `firmware/esp32/partitions.csv` 与 `validate` 均正常，总线枚举为 CH343/CH9102
  USB-UART（`1a86:55d3`「USB Single Serial」）。
- **定位**：
  - 默认带 stub 连接在 `MemData` 阶段失败：`Received message has invalid CRC`；
  - 关闭 stub 后 ROM 可完成 sync/detect/`checksum_md5`，但 `FlashData` 与
    `ReadFlash` 仍出现 `InvalidCrc` / 超时；
  - macOS 内核日志显示该 USB 设备反复 `hardware connection lost`，随后
    `AppleUSBHostPort::terminateDevice ... hardware port disabled`，即 USB 链路
    在传输中掉线并被系统禁口，属于数据线/转接/供电侧不稳定，而非芯片或固件问题。
- **改进**：
  - `flash.rs` 用 `Flasher::try_connect` 优先尝试 stub，失败后拿回连接自动改用
    ROM 直接烧录重试，并在日志提示“加载烧录 stub 失败…改用 ROM 直接烧录重试”；
  - 错误信息展开 `source()` 链（保留 `InvalidCrc` 等真实原因），并对
    `invalid crc` / `timeout` / `connection lost` / `device not found` 追加
    “USB 串口链路不稳定：请更换数据线或直连电脑 USB 口后重试”的提示；
  - `usb_port_info` 的 `serialport::available_ports()` 纳入
    `lock_hardware_enum()`，避免与 UI 刷新并发枚举 IOKit。
  - 删除临时诊断示例 `examples/hw_diag.rs`。
- **待硬件确认**：待用户更换数据线/直连 USB 口并重新插板后复测烧录。

### M2.4.10 主机侧 BLE 扫描/连接与 BLE 认证器状态读取（同日）

- **背景**：早期 BLE 配对卡片只解析串口日志并提示用户在系统蓝牙设置里手动
  搜索/连接，`librepass-hardware` 没有任何主机侧 BLE 能力；现补上应用内扫描与连接。
- **硬件层**（`librepass-hardware`）：
  - 新增 `ble_host`（依赖 `btleplug 0.13` + 单线程 Tokio 运行时后台线程）：
    8 秒 BLE 扫描并按 `LibreKey-*` 名称或 FIDO `0xFFFD` 服务过滤；
    connect → `discover_services` → 校验 `fidoControlPoint`(F1D0FFF1) /
    `fidoStatus`(F1D0FFF2) / `fidoControlPointLength`(F1D0FFF3) /
    `fidoServiceRevisionBitfield`(F1D0FFF4，要求 `0x20`) → 读取长度与版本 →
    订阅 `fidoStatus` → FIDO `PING`（`librepass-ble`）验证加密链路；
    连接/验证/断开/错误事件经通道回传，`Ctap` 命令支持 FIDO `MSG` 帧分片
    （`min(ControlPointLength, MTU-3)`）与通知重组（`KEEPALIVE` 顺延超时、
    `ERROR` 映射可读文案）。
  - `librekey-ble` 以路径依赖引入，复用其 `FidoFrameSplitter` /
    `FidoFrameAssembler` 与错误码常量。
  - `manage` 层抽出 `CtapChannel` trait：`CtapHidChannel`（原 CTAPHID 逻辑）与
    `BleCtapChannel`（FIDO BLE `MSG` 帧），`CtapClient<C>` 的 GetInfo / clientPIN /
    authenticatorConfig 命令与 PIN/UV Auth Protocol 1 实现不改；新增
    `read_status_ble` / `run_action_ble`。
- **桌面端**（`librepass-desktop`）：BLE 卡片新增“主机蓝牙（扫描 / 连接）”区：
  扫描/停止扫描、设备列表（名称 · 地址 · RSSI + `FIDO 0xFFFD` 标记，点击选中）、
  连接/断开、连接中与链路状态（等待配对/PING 验证 → 已验证 · RTT）、错误提示与
  可操作建议；串口收到发现窗口/广播日志时自动开始扫描；链路验证后可“读取认证器
  状态”并复用认证器管理状态块。新增 `ble_ui.rs` 与状态机单测；
  `BleHost` 随硬件页关闭而退出后台线程。
- **验证**：`cargo test --workspace` 全绿（`librepass-hardware` 47 项，含主机 BLE
  帧/过滤/长度解析等新增单测；`librepass-desktop` lib 25 项，含 BLE UI 状态单测 3 项）；
  `just check` 与 `cargo build -p librepass-desktop` 通过。
- **待硬件确认**：应用内扫描 → 连接 → 系统配对码弹窗 → 串口输入配对码 → PING
  验证 → 读取认证器状态的实机链路（需 ESP32 开发板 + 串口）。

### M2.4.11 线路 2（bridge 直连 BLE LibreKey）+ Just Works 无 PIN 兼容 + UI pump 重入崩溃修复（同日）

- **线路 2（`librepass-bridge` 直连 BLE）**：
  - 新增 `crates/librepass-bridge/src/ble.rs`：`BleTransport` 在 bridge 进程内维护
    一个长生命周期 `BleHost` 会话（首次请求 8 秒扫描 `LibreKey-*` / FIDO `0xFFFD`
    设备 → connect → 读取 GATT → 订阅 `fidoStatus` → FIDO `PING` 验证），已验证链路
    在后续 `create/get` 请求间复用；链路断开后由事件清理状态，下次请求重新扫描
    （固件仅在 BOOT 60 秒窗口广播）。`BleCtap2` 实现 `webauthn::Ctap2Channel`：把
    `[cmd, params…]` 作为 FIDO `MSG` 载荷经 `BleControl::ctap` 发送，解析响应首字节
    CTAP 状态并映射 `DeviceError`（`0x00` 后为 CBOR；超时映射 `Timeout`）。
  - `lib.rs` 新增 `Transport { Auto, Tcp, Ble }`：`Bridge::new` 仍为 TCP（兼容现有
    测试/调用）；`Bridge::with_transport` 支持 `auto`（先 TCP，连不上再走 BLE）、
    `ble`、`tcp`。`status` 返回 `transport` 字段（TCP 含 `upstream`/`channel`；BLE 含
    `device{id,name,address,mtu,controlPointLength,serviceRevision,verified}`/`rttMs`/
    `adapter`）。BLE 注册结果的 `transports` 报 `["ble"]`；错误映射带 BLE hint。
  - `main.rs` 新增 CLI：`--transport auto|tcp|ble`、`--ble` / `--tcp`、`--ble-name`、
    `--ble-scan-secs`，环境变量 `LIBREPASS_BRIDGE_TRANSPORT` / `LIBREPASS_BLE_NAME` /
    `LIBREPASS_BLE_SCAN_SECS`；native-messaging 默认 `auto`（无 TCP 守护进程时自动走
    BLE，无需改 Chrome 启动参数）。
  - 扩展 `popup.js` 状态展示兼容 BLE（设备名/地址/MTU/RTT）；`README.md`、
    `extensions/chrome/README.md`、`docs/platforms.md`、`docs/design/product-gui.md`
    同步线路 2 说明。
- **BLE 无 PIN（Just Works）兼容**：固件已为 `NoInputNoOutput` Just Works（无配对码，
  系统允许配对请求后自动加密绑定）。`ble_host` 文档/超时提示/`ble_error_hint` 改为
  不再要求配对码（仅当系统显示 6 位码时才提示经串口输入）；桌面 BLE 卡片只有在串口
  收到 `PasskeyPrompt`（旧版 KeyboardOnly 固件）时才显示“配对码”输入行与“发送配对码”
  按钮，Just Works 流程从主机已连接到已配对自动完成；链路等待文案改为“等待链路加密 /
  PING 验证…”。
- **UI pump 重入借用修复（`ui.rs:1831` panic）**：`spawn_ui_pump` 新增 `window_alive`
  原子标记（`open_window_for` 置真、`hide_to_tray` 置假）；窗口存活时用
  `WeakEntity::update_in`（内部 `try_borrow_mut`）执行 tick，遇到 macOS 输入事件派发
  期间重入主队列（App 已被可变借用）时直接跳过本次 tick 并在 16 ms 后重试，不再触发
  `RefCell already borrowed` panic（避免跨 FFI abort）；隐藏到托盘（无窗口句柄）仍走
  原 `update` 路径。tick 逻辑抽为 `AppView::tick_ui`。
- **验证**：`cargo test --workspace`、`just check`、`cargo build -p librepass-desktop`
  结果见交付说明；`librepass-bridge` 新增传输解析与 BLE CTAP 响应解析单测。
- **待硬件确认**：`librepass-bridge --ble --check` 与浏览器扩展经 BLE 直连完成
  create/get；桌面 BLE Just Works 连接（无配对码）实机验证。

### M2.4.12 适配 librekey-core 接口变更，修复 `just desktop` 编译失败（2026-12-18）

- **现象**：执行 `just desktop`，编译 `librepass-core` 失败：`set_prompt` / `poll_user`
  不是 `UiPlatform` 的成员、`DesktopPlatform: PromptSink` / `UserInput` 未实现、找不到
  `crypto::verify_der`；修掉后 `librepass-cli` 的 `cmd_remove` 又因 `State::load`
  返回元组报错。
- **根因**：兄弟项目 `librekey-core` 在本仓库上次适配（`LKS5` 时期）之后改了接口：
  - `16b07e6`：`UiPlatform` 拆为 `PromptSink::set_prompt` + `UserInput::poll_user`；
    large-blob 改为可拆分存储，`State::load` 返回 `(State, Option<LargeBlob>)`、
    `State::commit` 需传入 `&LargeBlob`；
  - `b3dc29e`：`crypto::verify_der` 门控到 `verify` feature；
  - `824a2ef`：新增 `UiPlatform::has_display()`（默认 `false`），无显示面的平台开机
    10 秒后拒绝 `authenticatorReset`。
- **修复**：
  - `DesktopPlatform`、桌面端 `ProductPlatform`、`SimPlatform` 与 hardware / runtime
    的测试平台分别实现 `PromptSink`、`UserInput`，`UiPlatform` 只保留覆盖项；
  - `librepass-core` 对 `librekey-core` 开启 `verify` feature（`verify_assertion*`
    是 CLI 与测试使用的公开 API）；
  - CLI `cmd_remove` 适配新签名，large-blob 数组随凭据表一起写回；
  - `DesktopPlatform` / `SimPlatform` 覆盖 `has_display() -> true`：两者的界面都会
    显示重置确认，保持"启动多久都可重置（需用户确认）"的原有行为。
- **快照布局与旧版判定**：`FileStorage` 没有独立 large-blob 区
  （`supports_large_blobs()` 为默认 `false`），引擎为 vault 写入的是**内嵌 v6 布局**
  （`"LKS\x06"`），不再是 `STATE_MAGIC`（v7）。`has_legacy_snapshot` 改为显式名单：
  `STATE_MAGIC | LEGACY_MAGIC_LKS6 | LEGACY_MAGIC_LKS5` 一律保留；只有 `LKS` + ASCII
  数字的更早布局（`LKS4` 及以前）才重置；其余内容交给引擎判定（损坏则告警锁定，
  不清空）。旧判定对 `"LKS\x06"` 是靠版本字节不是 ASCII 数字而放行的。
  **策略调整**：`LKS5` 保险库不再像 M2.4.8 那样被清空——当前 core 能读 v5（布局与
  v6 逐字节相同、凭据 ID 包裹算法未变），下次提交时原地迁移为 v6。
- **顺带修复测试偶发失败**：`librepass-cli` 的 `items_cli` 端到端测试用两次 CLI 调用
  （`items otp` → `items get`）比较当前 TOTP 码，但两次调用各在自己进程里取当前时间，
  码每 30 秒轮换，跨过轮换边界就断言失败（本次验证中触发一次）。改为最多三个窗口内
  重试：跨边界只会影响一次，真实不一致则每个窗口都复现。
- **验证**：`just check`、`just check-linux` 通过，`cargo clippy --workspace
  --all-targets` 无新增警告；`cargo test --workspace` 全绿（235 通过 / 0 失败 /
  1 ignored），`items_cli` 额外重复两轮通过。新增回归测试：`legacy_detection_follows_the_layouts_the_core_reads`
  （判定表）、`snapshot_written_by_the_engine_is_not_legacy`（引擎写入的布局不算旧版；
  v5 迁移后登录验签通过）、`snapshot_committed_by_the_engine_is_kept_across_restarts`
  （重启不改写 vault）。变异检查：把 `"LKS\x06"` 判为旧版时后两项失败，把 `LKS5`
  判为旧版时第二项失败；人为让 `items get` 输出错误的 TOTP 码时 `items_cli` 仍失败。
  `just desktop --vault <临时路径>`（Linux / Wayland）进程正常启动并持续运行、无报错，
  重启后 vault 字节不变；窗口与托盘交互待用户手动验收。

## M2.5 浏览器端到端测试 + 修复 Linux 虚拟设备的互操作问题（2026-12-19）

- **目标**：回答"基于 uhid 的模拟器 passkey 功能能不能做 e2e"，并把它做成可重复运行的
  测试：Web 端用 anycms-user（WebAuthn 实现）+ React 做一个模拟 RP 站点，浏览器是真实的
  Chrome，认证器是经 `/dev/uhid` 暴露的模拟器，中间没有任何替身。
- **新增**：
  - `e2e/rp`：模拟 RP 后端（anycms-user + 内存 SQLite + 静态托管 React 站点；独立 cargo
    项目，不进本 workspace——anycms-user 依赖私有 registry `r404`）；
  - `e2e/web`：React + Vite 测试站点（密码登录、绑定 Passkey / 安全密钥 / 免用户名
    Passkey、Passkey 登录、免用户名登录），每个动作把结果发布到 `window.__rp.last`；
  - `crates/librepass-sim/tests/e2e_uhid`（feature `e2e`，`just e2e`）：每个用例启动
    RP、全新 vault 的 `Sim`（`hid = true`）与自己的 Xvfb 上的 Chrome；Chrome 经
    `--remote-debugging-pipe`（fd 3/4 上的 JSON，无需 WebSocket / 端口）驱动；模拟器键盘
    用 `Sim::tap` 驱动；Chrome 自己的对话框用 `xdotool` 按键。5 个用例覆盖绑定 → 免密
    登录、安全密钥二步验证、免用户名登录、设备上拒绝、重复绑定（excludeList）。
  - `examples/uhid_probe.rs`：无窗口探针，自动应答提示并打印屏幕状态，配合
    `chrome://device-log` 手工排查。
- **第一次真机联调暴露并修复的问题**（此前 roadmap 里"Linux 真机 Chrome 枚举待验证"）：
  1. `librepass-core/transport/hid/hid_linux.rs`：Chrome（hidapi 写法）发给 hidraw 的
     OUTPUT 报告带 1 字节 report number 前缀（65 字节），Linux ≥ 6.3 原样透传到
     `UHID_OUTPUT`；直接截前 64 字节导致 Chrome 的 INIT 被读成 CID `0x00ffffff`，设备只回
     `INVALID_CHANNEL`，Chrome 报 `FIDO HID device timeout`。新增 `uhid_wire::output_report`
     剥离前缀（libfido2 的 64 字节裸写法不受影响）。
  2. `librekey-core/router.rs`：CTAPHID INIT 应答排在新分配的 CID 上。CTAP 2.1 §8.2.9.1.3
     要求应答走收到 INIT 的信道（广播信道），新 CID 只放 payload；Chrome（`ParseInitReply`）
     与 libfido2（`rx_preamble`）都会丢弃 CID 不匹配的帧，所以**任何真实客户端都连不上**
     （包括真插 USB 的 LibreKey 硬件）。自家客户端（`Device::transact`、`TcpDevice`）恰好
     容忍，因此一直没发现。`librepass-hardware/manage.rs` 的主机端也依赖了旧行为（把应答
     包的 CID 当成分配结果），一并改为取 payload 里的 CID——原先那段代码只能连自家固件，
     连不上任何按规范应答的安全密钥。
  3. `librekey-core/ctap2/get_info.rs`：`options` map 与 `algorithms` 条目的键序不符合
     CTAP 2.1 §6 的 canonical 排序（Chrome：`Map keys must be strictly monotonically
     increasing…`，libfido2：`ctap_check_cbor: invalid cbor`）。
  4. 同文件：`getInfo` 后半段键号用的是 PS 之前的草案编号（`0x0C` minPINLength、`0x0D`
     firmwareVersion、`0x0E` forcePINChange、`0x13` remainingDiscoverableCredentials）。
     CTAP 2.1 PS（2021-06-15）是 `0x0C` forcePINChange、`0x0D` minPINLength、`0x0E`
     firmwareVersion、`0x14` remaining；Chrome 在 `0x0C` 读到非 bool 即判定整个响应无效，
     退回"仅 U2F"。`librepass-core/info.rs`、`librepass-hardware/manage.rs` 的解析同步改正。
  5. `librekey-core/ctap2/get_assertion.rs`：credProtect 级别 2 的凭据在"无 allowList"时被
     无条件排除；规范只要求在"无 allowList **且** uv=false"时排除。Chrome 给所有 passkey
     注册默认带 `credProtect: 2`，于是 Chrome 创建的 passkey 一律无法免用户名登录
     （设备回 `NO_CREDENTIALS`）。
  - 第 2 项的回归测试在 `librekey-core`（`router` 的链路层单测），第 3–5 项在
    `librekey-host`（`flows.rs` / `ui_pin.rs`，含一个通用的"每个 map 的键严格递增"断言）；
    `librekey-host` 里按旧键号写的断言同步更正。
- **顺带修复**：
  - `librepass-sim` / `librekey-ui` 的键盘扫描器：`#` 短按确认后，若设备在 ≥ ~655 ms 内
    没有再扫描（提交存储 / 算签名 / 磁盘卡顿期间持锁），恢复扫描时第一次采样看到的是
    "已松开但还没过 15 ms 去抖"，`stable` 仍是按下且距 `Pressed` 已超 700 ms，于是把短按
    判成长按、打开设置菜单（e2e 的免用户名登录用例 33 次运行里撞上 2 次，轨迹是
    `Sign in? → #` 之后 ~880 ms 出现 `settings menu`）。长按判定现在要求原始采样仍是
    按下。固件写 flash 期间同样会触发，`librekey-ui` 一并修复。
  - `librepass-cli` 的 `cli_auth` 偶发失败：凭据 ID 的 base64url 以 `-` 开头（值 62，约
    1/64）时，`--credential-id <值>` 被 clap 当成选项；改为 `--credential-id=<值>`
    （400 次压测 0 失败）。
- **测试自身的两个坑**（已写进 `support/` 的注释与 `e2e/README.md`）：设备回复之前 Chrome 显示的
  不是账户选择器，这时的 Enter 会选中别的机制，所以设备完成后先静默一段时间再操作对话框
  （当时记成"提前到达的 Enter 让选择器失去默认焦点"，解释有误，根因见 M2.5.2）；Xvfb 要用
  SIGTERM 结束，强杀会在 `/tmp` 留下 lock / socket 文件。
- **未改、留给决策**：onboard PIN 模式的 `getInfo` 声明 `clientPin: false`，Chrome 据此在设备
  回 `OPERATION_DENIED`（用户按 `*` 拒绝）时不让请求失败，而是弹"PIN required — Set up a new
  PIN"；省略 `clientPin` 即可避免，但该声明被 `librekey-host` 的测试固定，属有意设计。
  另：`excludeList` 命中时不等用户在场就回 `CREDENTIAL_EXCLUDED`（CTAP 2.1 §6.1.2 要求先触摸）。
- **验证**（Linux / Fedora 45，内核 7.3.8，Chrome 159，libfido2 1.17）：
  - `just e2e`：从构建到测试一条命令走通，5 个用例约 21 秒；套件连续 10 轮 5/5
    （50/50，其中几轮与其它编译任务并行）。
  - `cargo test --workspace` 全绿（242 通过 / 0 失败 / 1 ignored），`just check` 通过，
    `cargo clippy --workspace --all-targets --features librepass-sim/e2e` 无新增警告。
  - 兄弟仓库 `librekey`：`cargo test --workspace --exclude librekey-fw-esp32` 276 通过 /
    0 失败；相关 crate clippy 干净。
  - 变异检查：逐个回退修复，对应的回归测试变红——INIT 应答回到新 CID、credProtect
    级别 2 的排除条件、`getInfo` 的算法键序与 `0x14` 键号、键盘长按判定。
  - libfido2 1.17（`fido_dev_open`）：修复前 INIT 后一直等到超时，修复后 `FIDO_OK`、
    `is_fido2 = true`、`has_uv = true`。
  - **未验证**：`librekey` 的改动只跑了主机侧测试，固件没有烧录到硬件；真插 USB 的
    LibreKey 硬件没有实测（INIT 应答与 `getInfo` 的修复依据是规范原文和 Chrome / libfido2
    的源码）；macOS / Windows 未跑。
  - **CH32V203 固件在本机链接不过**（与本次改动无关）：`just build-ch32` 报
    `section '.rodata' will not fit in region 'FLASH': overflowed by 12 bytes` /
    `.data … 48 bytes`；用干净的 `HEAD` 工作树构建，报错一字不差。修改前后溢出量相同，
    说明这几处修复没有增大固件。大概率是本机工具链（stable 1.100.1）生成的代码比 CI 用的
    版本大，固件本就贴着 123392 字节的代码区上限。

## M2.5.1 Web 端的 RP 改为 anycms-user 的 example（2026-12-19）

- **调整**：M2.5 把模拟 RP 后端写成了本仓库的独立 cargo 项目 `e2e/rp`（照着 anycms-user 的
  `examples/webauthn.rs` 搭）。被验证的 Web 端应当就是 anycms-user 自己的示例，所以把后端
  搬进 anycms-user 仓库，成为它的 example `webauthn_e2e`
  （`crates/anycms-user/examples/webauthn_e2e.rs`，`required-features` 与 `webauthn` 示例相同）；
  `e2e/rp` 删除。本仓库只保留测试站点（`e2e/web`）和测试本体。
- **example**：库用法与 `webauthn` 示例一致（内存 SQLite、预置 `admin / admin123`、MFA 门控带
  WebAuthn、四组接口），区别是不内嵌页面而是托管外部构建的前端（`--web DIR` / `WEB_DIST`）、
  端口可配（`--port N` / `RP_PORT`，默认 9087）、可追加账号（`--user NAME:PASSWORD`），监听后
  在 stdout 打印 `RP_READY http://localhost:<port>`，日志为纯文本。默认托管
  `../../librekey/librepass/e2e/web/dist`（从 anycms-user 仓库根目录运行时）。
- **anycms-user 侧入口**：`just run-webauthn-e2e`（单独运行 example）、`just webauthn-e2e`
  （= 本仓库的 `just e2e`，参数透传）；`docs/webauthn-guide.md` 补了说明。
- **本仓库**：测试改为运行 anycms-user 构建出的 example 二进制（检出位置取
  `LIBREPASS_E2E_ANYCMS_USER`，默认 `../../anycms-rs/anycms-user`）；`just e2e-rp` 构建这个
  example（`cargo build --example webauthn_e2e --features "mfa-webauthn,anycms-auth-backend"`）。

## M2.5.2 端到端测试的稳定性加固、设备泄漏修复、手工测试入口（2026-12-19）

- **背景**：M2.5.1 之后连跑 5 轮 `just e2e`，2 轮失败，都发生在机器高负载时（同时跑着两个仓库的
  全量编译）。逐项排查下来，修了一个产品缺陷和测试里的三处问题。
- **产品缺陷：`Runtime` 被 drop 之后虚拟 HID 设备不撤回**（`librepass-runtime/src/lib.rs`）：
  `Sim` / `Runtime` 没有任何停机机制，传输线程的停机标志没人置位，HID 线程和它创建的
  `/dev/uhid` 设备一直活到进程退出。同一进程里反复创建 runtime 时（这些测试，以及将来任何
  "重开 / 切换保险库"的功能）设备和线程会累积：e2e 跑到最后一个用例时，Chrome 面前摆着 5 个
  同款设备。一个进程一个 runtime 的 GUI 应用不受影响。修复：`Transport`（停机标志 + 线程
  句柄）在 drop 时置位并 join，HID 线程退出时销毁虚拟设备，"runtime 没了"和"设备没了"从此
  是同一时刻。修复后手工验证：3 个模拟器对应 3 个设备和 3 个端口，drop 后 18 ms 内全部撤回。
  回归测试 `dropping_the_runtime_stops_its_transports` 覆盖单次 drop；去掉修复后该测试
  变红（变异检查）。
- **测试驱动器**（`tests/e2e_uhid/support/`）：
  1. 按键由"按一下就当生效"改为"按到生效为止"：每个键按下后看屏幕有没有变（数字看位数，
     确认 / 触摸看提示），没变就重按，最多 8 次。按键只保持 45 ms、设备线程每 4 ms 采样一次，
     满负载时可能一次都没采到——高负载下设置 PIN 的第二步，5 次按键设备一位都没登记。
  2. 重按引出的竞态：按 `#` 提交 PIN 后，设备先发布"同一提示、位数清零"的中间态再去存 PIN，
     驱动器把它当成提交没被接受，又按了几次 `#`，落在了下一张提示上。修正：提交被接受后
     只等不重按（`submitted_signature`）。
  3. RP 二进制的兜底：`just e2e-rp` 构建后把 example 复制到 `target/e2e/`。cargo 重新链接
     example 时会先删掉旧二进制（IDE 后台跑 clippy 就会触发），测试在这个空档里用副本。
- **Chrome 的对话框**（推翻了 M2.5 里"提前到达的 Enter 让账户选择器失去焦点"的解释）：
  - 驱动器等待的起点有 bug："设备做完后等一会再操作对话框"是从循环**第一次**看到设备空闲
    起算的，而请求还没发到时设备本来就是空闲的。
  - 设备回复之前，Chrome 显示的是另一张 sheet：机制选择器（焦点在「Use a phone or tablet」）
    或 "Turn on Bluetooth?"（默认按钮「Turn on」）；账户选择器在设备回复之后才换上来。
    这段时间里的 Enter 会选中当时带焦点的控件。
  - 选账户改为点击 Continue（`xdotool`，位置由窗口几何算出）。Chromium 的
    `DefaultInputProtectionPolicy` 会丢弃 sheet 切换之后、以及上一次输入之后一个双击间隔内的
    点击，被丢弃的点击也算输入——间隔比它短的连点永远到不了按钮（实测每 ~425 ms 点一次，
    近 40 秒内没有一次生效）。
  - 现在的规则：设备每应答完一个提示就重新等 `DIALOG_SETTLE`（1 s）再操作；没生效则间隔
    加倍（2、4、8 s…）。
  - 附带发现：设备回复很慢时（实测约 9 s；6 s 不会），Chrome 先切到 "Use your security key"，
    等约 11 s 后向设备发第二个 getAssertion（再输一遍 PIN 并触摸），然后才显示账户选择器。
    这是 Chrome 的行为，不是设备缺陷，测试不需要特别处理。
- **手工测试入口**：`just e2e-serve`（构建站点与 RP 并前台运行）、`just e2e-uhid`（模拟器带
  `--hid` 启动，每次一个全新的保险库），在自己的浏览器里试；anycms-user 的
  `docs/webauthn-guide.md` 里也指了路。
- **验证**（Linux / Fedora 45，Chrome 159.0.8154.107）：
  - `just e2e` 全套 5 个用例，共 11 轮全部 5/5：正常速度 5 轮；每键第一次必丢 2 轮；每键前
    停 500 ms 2 轮；每键前停 1000 ms 2 轮（后三种用临时注入的驱动器，不入库）。修复前正常
    速度下"免用户名登录"必挂。
  - `cargo test --workspace` 243 通过 / 0 失败 / 1 ignored；clippy（全部目标，含 e2e feature）
    在改动的文件上无发现。
