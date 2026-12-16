# LibrePass 开发进度记录

> 本文件按里程碑记录已完成的工作、验证方式与后续计划；详细设计见
> [design/product-gui.md](design/product-gui.md) 与 [design/sim-gui.md](design/sim-gui.md)，
> 架构细节见 [architecture.md](architecture.md)，平台差异见 [platforms.md](platforms.md)。

当前版本：`0.1.0`（workspace：`librepass-core` / `librepass-cli` /
`librepass-runtime` / `librepass-sim` / `librepass-desktop`）。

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