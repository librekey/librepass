# LibrePass Simulator（`librepass-sim`）UI 设计

状态：已实现（与代码同步）· 目标平台：Linux / macOS / Windows · 技术栈：Rust + GPUI（`gpui-kit`）

> 本文描述开发者/硬件保真模拟器 `librepass-sim` 的界面设计。面向最终用户的软件
> 安全密钥产品界面见 [product-gui.md](product-gui.md)；两者共用 `librepass-runtime`、
> 同一套设计 token 与托盘交互模式，区别在于前端呈现：模拟器展示虚拟硬件
> （4×3 键盘 + 128×64 OLED + LED），产品端使用原生确认/PIN 弹窗。

---

## 1. 定位与原则

**定位**：验证 LibreKey 固件交互与认证器行为的桌面模拟器——在软件里复刻硬件
token 的输入/显示界面，同时提供一个开发者控制台来扮演依赖方（WebAuthn RP）。

1. **硬件保真**：左侧虚拟设备与实体 LibreKey 一致（4×3 键盘、SSD1306 128×64
   单色 OLED、状态 LED）；所有认证提示都出现在 OLED 上，必须通过键盘回答。
2. **开发者控制台**：右侧把“浏览器/RP 侧”的操作（发起注册、登录、修改 PIN、
   查看验签结果、管理凭据、查看日志）集中在一个可滚动列中。
3. **状态透明**：传输（虚拟 HID、TCP 桥）、PIN 模式、当前设备屏幕内容、忙碌状态
   都以 chip/徽章形式实时可见。
4. **与产品 GUI 同源**：共用调色板、圆角、托盘图标与“关闭窗口进托盘继续后台运行”
   的交互；模拟器本身不追求产品化叙事（无侧边栏、无向导、无解锁页）。

---

## 2. 窗口与布局

- 窗口标题 `LibrePass Simulator`；默认 `1140 × 860`，最小 `980 × 760`。
- 左右两栏：左侧设备区固定宽 `520px`（垂直居中），右侧控制台占满剩余宽度，
  整体是一个带常显滚动条的垂直滚动区域。

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ LibrePass Simulator                                                          │
│ ┌──────────────────────────┐  ┌────────────────────────────────────────────┐ │
│ │        [LED ●]           │  │ Simulator Console                          │ │
│ │  ┌────────────────────┐  │  │ Drive the passkey from here — every prompt │ │
│ │  │   OLED 128×64 3×   │  │  │ appears on the OLED and is answered with   │ │
│ │  │   (framebuffer)    │  │  │ the keypad.                                │ │
│ │  └────────────────────┘  │  │ [vault][credentials][PIN][UV mode]          │ │
│ │   ┌────┬────┬────┐       │  │ [virtual HID][TCP bridge][device]           │ │
│ │   │ 1  │ 2  │ 3  │       │  │ ┌─ WebAuthn ceremony ──── [READY/BUSY] ──┐ │ │
│ │   ├────┼────┼────┤       │  │ │ RP ID [example.com] User [alice]        │ │ │
│ │   │ 4  │ 5  │ 6  │       │  │ │ [✓] Require user verification (PIN)     │ │ │
│ │   ├────┼────┼────┤       │  │ │ ● Prompt on device — use the keypad      │ │ │
│ │   │ 7  │ 8  │ 9  │       │  │ │ [Register passkey][Sign in][Change PIN] │ │ │
│ │   ├────┼────┼────┤       │  │ │ hint...                                 │ │ │
│ │   │ *  │ 0  │ #  │       │  │ └─────────────────────────────────────────┘ │ │
│ │   └────┴────┴────┘       │  │ ┌─ WebAuthn result ───────────────────────┐ │ │
│ │                          │  │ │ credentialId / flags / clientData / ... │ │ │
│ │                          │  │ └─────────────────────────────────────────┘ │ │
│ │                          │  │ ┌─ Passkeys in vault ─────────────────────┐ │ │
│ │                          │  │ │ …credId… copy remove                     │ │ │
│ │                          │  │ └─────────────────────────────────────────┘ │ │
│ │                          │  │ ┌─ Activity log ──────────────────────────┐ │ │
│ │                          │  │ │ 12:03 [ok] Passkey created for …         │ │ │
│ │                          │  │ └─────────────────────────────────────────┘ │ │
│ │                          │  │ Keyboard: 1–9 · 0 · * · # · Backspace = *   │ │
│ └──────────────────────────┘  └────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. 设备卡片（左侧）

| 元素 | 设计 |
|------|------|
| LED | 状态灯，按固件模式闪烁：`0` 灭、`1` 常亮、`2` 400 ms 慢闪、`3` 120 ms 快闪 |
| OLED | 128×64 帧缓冲按亮像素连续段绘制（每像素 3× 放大，颜色 `#B9ECFF`），不依赖字体渲染，与固件像素一致 |
| 键盘 | 4×3：`1 2 3 / 4 5 6 / 7 8 9 / * 0 #`；可鼠标点击，也可电脑键盘输入 |
| 按键反馈 | 按下高亮；长按填充进度条，700 ms 判定为长按（长 `#` 打开/取消菜单，长 `*` 清空 PIN） |
| 副标题 | `SSD1306 128×64 · {onboard PIN / clientPIN} · {USB HID / no virtual HID}` |

OLED 页面：Idle、设置菜单（`Change PIN` / `About` / `Back`）、Touch 确认提示、
PIN 输入（显示目的、位数、短提示/重试）、Message toast（2 秒）。

---

## 4. 控制台（右侧）

按从上到下的阅读顺序排列：

### 4.1 标题与状态 chips

- 标题 `Simulator Console` + 一句操作说明。
- 7 个 chips（`label` 次要色 + `value` 主色 + 可选状态圆点）：
  `vault`（保险库文件名）、`credentials`（`N (M resident)`）、
  `PIN`（`set · N retries` 绿点 / `not set` 橙点）、`UV mode`（`onboard PIN (uv)` / `clientPIN`）、
  `virtual HID`（后端名如 `linux-uhid` 绿点 / `not exposed` 橙点）、
  `TCP bridge`（绑定地址绿点 / `off` 灰点）、`device`（OLED 状态摘要：`idle` /
  `settings menu (item N)` / Touch 文本 / PIN 标题+位数 / Message 文本，非 idle 时青色点）。

### 4.2 WebAuthn ceremony 卡片

- 标题 + 状态徽章：`READY`（绿）、`BUSY`（橙，操作已入队未到提示）、
  `WAITING FOR KEYPAD`（青，OLED 正在显示 Touch/PIN 提示）。
- 输入：`RP ID`（默认 `example.com`）、`User name`（默认 `alice`），点击聚焦，
  支持键入/退格/Enter/Esc 退出编辑，最长 64 字符；聚焦时显示光标 `▏`。
- `Require user verification (PIN)` 开关（自绘复选框 ✓）。
- 忙碌横幅：等待提示时显示“● Prompt on device — use the keypad / # * keys”，
  排队时显示“● Running ceremony…”。
- 三个按钮：`Register passkey`（主按钮）、`Sign in`、`Change PIN`。
- 动态提示（hint）：
  - 等待 PIN → “Device is asking for the PIN on the OLED — type it on the keypad, then press # (hold # cancels).”
  - 等待触控 → “Device is waiting for confirmation on the OLED — press # to approve, or * to deny.”
  - 排队/忙碌 → “Ceremony queued — waiting for the device to answer…”
  - clientPIN → 说明 onboard PIN 与 Change PIN 不可用，可触摸确认，CLI 切换 `librepass pin onboard`
  - UV 开且未设 PIN → 说明 Register 会引导设置 PIN（New PIN → Repeat PIN → Confirm）
  - UV 开 → 说明输入 onboard PIN 后 `#` 确认
  - UV 关 → 说明只做触控确认（`#` Confirm / `*` Deny）

**禁用规则**：`busy = OLED 处于 Touch/Pin 提示 || 本地 pending_launch 未清除`。
- 忙碌时：三个按钮与 UV 开关禁用（不响应点击；若仍触发，日志写入
  “Device is busy — answer the pending prompt on the keypad first”）。
- `Change PIN` 额外要求 `onboard PIN` 模式；clientPIN 模式下禁用。
- `pending_launch` 在点击操作时置位，在 OLED 进入提示、收到 Ceremony 结果、
  出现 `Onboard PIN updated` / `PIN change failed` 日志或 30 秒安全超时后清除。

### 4.3 WebAuthn result 卡片

- 注册：`credentialId`、`publicKeyCose`、`authData` flags（UP/UV/AT、signCount、`fmt`）、
  `rpIdHash`、`clientDataJSON` 摘要（type/origin/challenge）。
- 登录：`credentialId`、user、flags、`clientDataJSON` 摘要与 challenge，
  以及 RP 验签结论 `VERIFIED · UV ✓` / `VERIFIED · no UV` / `INVALID ✗`；
  失败显示 `FAILED ✗` 与 CTAP 错误文本。

### 4.4 Passkeys in vault 卡片

- 列出全部凭据（最新在前）：站点头像/域名、用户名、`可发现/仅本设备 · credProtect Lx · 签名 N 次`、
  凭据 ID（省略显示）。
- 每条操作：`copy`（Base64URL 凭据 ID → 剪贴板并记日志）、`remove`（从保险库删除并持久化）。
- 空态：提示先在左侧发起 Register。

### 4.5 Activity log 卡片

- 最近 200 条事件（最新在前），时间 `mm:ss`、级别色点（info 灰 / ok 绿 / err 红）、文本。

### 4.6 底部键盘提示

`Keyboard: 1–9 · 0 · * (Shift+8) · # (Shift+3 / Enter) · Backspace = * · click or hold key caps for long-press`

---

## 5. 键盘映射

| 电脑按键 | 映射到虚拟键盘 |
|----------|----------------|
| `1`–`9`、`0` | 对应数字键 |
| `*`（或 `Shift+8`） | `*`（拒绝 / 返回 / 退格 / 清空） |
| `#`（或 `Shift+3`、`Enter`） | `#`（确认 / 选择 / 提交） |
| `Backspace` / `Delete` | `*` |
| 鼠标按住键帽 ≥ 700 ms | 长按（长 `#` 打开菜单 / 取消，长 `*` 清空 PIN） |
| `Esc` | 退出文本输入聚焦 |
| 键入字符 | 文本字段聚焦时直接输入 |

`key_char` 优先于物理键名，兼容非美式布局；按住状态由 `on_key_up` 释放，
窗口失焦时释放全部按键。

---

## 6. 托盘与后台驻留

- 关闭窗口：隐藏到系统托盘（macOS `ActivationPolicy::Accessory` + `remove_window`），
  设备线程、`--hid`、`--tcp` 继续运行；窗口可被托盘 Show 重新打开（复用同一视图）。
- 菜单：`Show LibrePass` / `Quit LibrePass`；左键单击/双击图标显示窗口。
- Tooltip：`LibrePass Virtual Passkey — {N} passkey(s) — {HID via linux-uhid | HID off}`
  + 非 idle 时追加 ` — {设备状态}`。
- 无法创建托盘图标时：关闭窗口直接退出，避免留下无法访问的进程。

---

## 7. 视觉规范（与产品 GUI 共用）

| Token | 值 | 用途 |
|-------|----|------|
| `BG` | `#0B0F14` | 窗口背景 |
| `SURFACE` | `#121821` | 控制台面板背景 |
| `CARD` | `#161D27` | 卡片、chips |
| `BORDER` | `#243041` | 卡片/面板描边 |
| `TEXT` | `#E6EDF5` | 主文字 |
| `MUTED` | `#8A98AB` | 次要文字、chip 标签 |
| `DIM` | `#56637A` | 弱提示、底部键盘说明 |
| `ACCENT` | `#63D2FF` | 主按钮、等待徽章、高亮、托盘图标 |
| `OK` | `#74E0A4` | 成功 / 就绪 / PIN 已设置 |
| `WARN` | `#C9954A` | 注意（PIN 未设置、虚拟 HID 未暴露） |
| `ERR` | `#FF6B6B` | 错误 / 删除 / 失败 |
| OLED | `#B9ECFF` | 帧缓冲亮像素 |

- 圆角：面板 18px、卡片 12px、chip/输入/按钮 8px、徽章 999px。
- 字体：系统 UI 字体；日志、凭据 ID、RP 数据使用等宽字体（macOS Menlo /
  Windows Consolas / Linux DejaVu Sans Mono）。
- 徽章配色：`READY` 绿（`#74E0A4` on `#13261F`）、`BUSY` 橙（`#F2C46D` on `#2F2616`）、
  `WAITING FOR KEYPAD` 青（`#9FD8F5` on `#122235`）。
- 主题：仅深色（`ThemeMode::Dark`）。

---

## 8. 与产品 GUI 的关系

| 维度 | `librepass-sim`（本文） | `librepass-desktop`（[product-gui.md](product-gui.md)） |
|------|--------------------------|--------------------------------------------------------|
| 定位 | 开发者/硬件保真模拟器 | 日常使用的软件安全密钥 |
| 共享层 | `librepass-runtime` + `DevicePlatform`（`SimPlatform`） | `librepass-runtime` + `DevicePlatform`（`ProductPlatform`） |
| 认证确认 | OLED 文本提示 + 虚拟键盘 `#`/`*` + 数字键 PIN | 居中确认/PIN 弹窗 + 允许/拒绝按钮 + 内联 PIN 输入框 |
| 凭据管理 | 控制台列表（复制/移除） | 三栏主窗口：搜索、详情、复制、删除确认 |
| 导航 | 单页：设备 + 控制台 | 侧边栏：概览/通行密钥/活动记录/安全/设置 |
| 托盘 | Show / Quit；tooltip 含设备状态 | 打开 / 退出；tooltip 含凭据数、通道与待确认状态 |
| 视觉 | 共用同一深色色板与托盘图标（`#63D2FF`） | 同一色板；计划增加浅色主题 |

---

## 9. 测试与验收

- 纯逻辑单测：板级/控制器（25）、托盘辅助（3：菜单映射、tooltip 文本、图标 alpha/颜色）。
- 集成流程（`crates/librepass-sim/tests/sim_flow.rs`，4）：onboard PIN 引导注册、
  带 PIN 的登录/改 PIN/拒绝、RP 验签与凭据删除、TCP `INIT` + `getInfo` 往返。
- 跨平台：`just check-sim-windows`（Windows msvc 类型检查），`tray-icon` Linux `ksni` 检查。
- 手动验收：`just sim`（Linux 默认尝试 `/dev/uhid`）、`just sim-hid`、`just sim-tcp`；
  界面、键盘手感、托盘菜单与 Linux 真机 Chrome 枚举由用户手动验证。