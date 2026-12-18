# LibrePass Desktop — 产品 GUI 设计

状态：设计稿（v1，M1 已实现）· 目标平台：Linux / macOS / Windows · 技术栈：Rust + GPUI（`gpui-kit`）

> 开发进度见 [../progress.md](../progress.md)；模拟器 UI 设计见 [sim-gui.md](sim-gui.md)
> （两者共用同一套设计 token 与托盘图标）。

> 本文描述的是**面向最终用户的产品应用**（暂命名 `librepass-desktop`），
> 不是现有的 `librepass-sim` 开发者模拟器。模拟器保留：它复刻 LibreKey
> 硬件的 4×3 键盘 / 128×64 OLED，用于验证固件交互；产品应用不再展示假硬件，
> 而是把同一套 CTAP2 认证器包装成一个“系统里的软件安全密钥 / 通行密钥保险库”。

---

## 1. 产品定位与设计原则

**一句话定位**：LibrePass 是电脑上的软件安全密钥——浏览器里的网站请求通行密钥时，
由 LibrePass 确认身份；所有通行密钥存在本机加密保险库中，用户可查看、管理和删除。

四条设计原则：

1. **系统钥匙串，而不是模拟器**：界面围绕“用户要完成的事”（看有哪些通行密钥、
   批准一次注册/登录、改 PIN、检查浏览器接入）组织，不出现键位、帧缓冲、LED 等硬件概念。
2. **一个窗口，一条主线**：主窗口 = 左侧导航 + 中间列表 + 右侧详情；任何设置都能在
   两次点击内到达。首次启动用三步向导完成“保险库 → PIN → 浏览器接入”。
3. **认证弹窗要快、要准、要可拒绝**：浏览器请求到达时，优先把确认窗口拉到最前
   （隐藏到托盘也要弹），用人类可读的域名 + 动作（“注册通行密钥 / 登录”）说明请求，
   主按钮是“允许”，次按钮是“拒绝”，倒计时结束自动拒绝。
4. **平台能力如实呈现**：Linux 直接显示内核虚拟 HID 状态；macOS 未签名/无授权时明确
   说明需要 Apple 授权或改用浏览器扩展桥；Windows 直接引导安装浏览器扩展。
   不假装“已连接”。

---

## 2. 信息架构

```
LibrePass（主窗口）
├── 顶部栏：保险库状态（已解锁/已锁定）· 安全密钥连接状态 · 锁定按钮 · 设置
├── 侧边栏
│   ├── 概览        Overview
│   ├── 通行密钥    Passkeys（默认首页）
│   ├── 活动记录    Activity
│   ├── 安全        Security（PIN / UV / 自动锁定）
│   ├── 硬件设备    Hardware（LibreKey 固件构建 / 烧录 / 串口监视 / 诊断验收）
│   └── 设置        Settings（语言 / 托盘 / 启动 / 备份 / 重置）
├── 模态流程
│   ├── 首次启动向导（创建保险库 → 设置 PIN → 浏览器接入）
│   ├── 解锁保险库（口令）
│   ├── 认证确认（注册 / 登录 / 需要 PIN）
│   └── 删除确认
└── 托盘常驻：状态提示 · 打开主窗口 · 锁定 · 退出
```

窗口尺寸：默认 `1180 × 760`，最小 `960 × 640`。三栏宽度：侧边栏 `208px`，
列表自适应，详情面板 `360px`（未选中时收起，列表占满）。

---

## 3. 主界面线框（通行密钥页）

```
┌──────────────────────────────────────────────────────────────────────────────┐
│  LibrePass        ● 已解锁          ● 安全密钥已就绪 (linux-uhid)   [锁定] [设置]│
├──────────┬─────────────────────────────────────┬─────────────────────────────┤
│ 概览      │  通行密钥            [搜索域名/用户名] │  通行密钥详情                 │
│ ▸通行密钥 │  ┌───────────────────────────────┐  │  [G] github.com              │
│  活动记录 │  │ [G] github.com                │  │      alice@example.com       │
│  安全     │  │     alice@example.com         │  │  ─────────────────────────── │
│  设置     │  │ 可发现 · 需 PIN · 使用 3 次     │▸ │  凭据 ID   AbCd…9xQ2  [复制] │
│          │  └───────────────────────────────┘  │  算法      ES256             │
│          │  ┌───────────────────────────────┐  │  类型      可发现 (resident) │
│          │  │ [W] webauthn.io               │  │  credProtect  level 2        │
│          │  │     alice                     │  │  用户验证   必需 (UV)         │
│          │  │ 可发现 · 触摸确认 · 使用 1 次    │  │  签名计数   17               │
│          │  └───────────────────────────────┘  │  创建时间   2026-12-17 10:24  │
│          │                                     │  最近使用   2026-12-17 10:31  │
│          │                                     │  [复制凭据 ID]  [删除通行密钥] │
│ ──────── │                                     │                             │
│ 3 个通行密钥│                                     │                             │
└──────────┴─────────────────────────────────────┴─────────────────────────────┘
```

### 3.1 通行密钥列表

- **排序**：最近使用优先；可切换“按站点 / 按创建时间”。
- **行内容**：站点首字母圆形头像、`rp_id`、`user_name`、标签行
  （可发现 / 仅本设备、是否要求 PIN、使用次数、最近使用时间）。
- **搜索**：按 `rp_id` 或 `user_name` 过滤；无结果时给出空态说明。
- **批量操作**：右侧详情面板提供复制凭据 ID、删除；列表行支持更多菜单
  （复制凭据 ID、复制用户名、删除）。
- **非可发现凭据**（resident=false）同样列出，标注“仅本设备”，说明它只能用于
  该站点本机登录。

### 3.2 凭据详情

| 字段 | 说明 |
|------|------|
| 凭据 ID | Base64URL，长文本省略显示，复制按钮写剪贴板并 toast |
| RP ID / 用户名 / 显示名 | 来自凭据元数据 |
| 算法 | ES256（P-256） |
| 可发现 | 是/否（resident credential） |
| credProtect | level 1/2/3 |
| 用户验证 | 必需(UV) / 无要求 |
| 签名计数 | signCount，用于 RP 侧防克隆校验 |
| 创建 / 最近使用 | 本地时间；无记录显示“—” |
| 删除 | 红色按钮，二次确认弹窗，说明“删除后该站点将无法用此通行密钥登录，且不可恢复” |

---

## 4. 认证交互（产品核心）

浏览器（通过虚拟 HID，或 Windows/macOS 的浏览器扩展桥）发起 CTAP2 请求后：

```
        ┌──────────────── 认证确认窗口（最前，居中 420px）────────────────┐
        │  LibrePass                                                  [×] │
        │  ┌──────┐                                                      │
        │  │  G   │  github.com                                          │
        │  └──────┘  请求：注册通行密钥（Passkey）                          │
        │  账户：alice@example.com                                         │
        │  验证方式：需要输入 PIN                                          │
        │  ─────────────────────────────────────────────────────────────  │
        │  PIN  [ ● ● ● ● ● ● ]                              剩余尝试 5 次  │
        │  [ 拒绝 ]                                       [ 允许并继续 ]   │
        │  15 秒后自动拒绝                                                 │
        └──────────────────────────────────────────────────────────────────┘
```

**两种类型统一一套弹窗**：

- **注册（makeCredential）**：标题“注册通行密钥”，展示 RP 域名 + 账户名；
  若要求 UV 或需要设置 onboard PIN，内联 PIN 输入（首次会走“新 PIN → 重复 PIN”）。
- **登录（getAssertion）**：标题“登录”，展示 RP 域名 + 匹配到的账户；
  若凭据要求 UV 或 UP 确认，展示 PIN 输入框或“触摸确认”大按钮。

**交互细节**：

- 窗口隐藏到托盘时：先弹系统通知，同时将确认窗口置前并请求焦点（`ActivationPolicy` 临时
  切回 `Regular`）；用户不理会则倒计时结束自动拒绝。
- 键盘：`Enter` = 允许，`Esc` = 拒绝；PIN 输入框聚焦，数字键直接输入。
- PIN 错误：内联红字提示错误次数，`retries_left` 来自认证器；剩余 0 次时禁用输入并
  显示 `PIN 已锁定，请使用 PUK/重置`（按核心实际能力提示）。
- 点击“拒绝”或超时：认证器返回 `CTAP2_ERR_KEEPALIVE_CANCEL` / 操作超时，浏览器侧
  立即结束等待；主窗口活动记录里记一条“已拒绝”。
- 单实例串行：同一时刻只允许一个待确认请求，队列中新请求排队并在弹窗关闭后自动弹出。

---

## 5. 页面设计

### 5.1 首次启动向导

三步卡片式向导（窗口 `720 × 520`）：

1. **创建保险库**：设置口令 + 确认口令，强度条，说明“口令用于加密本机通行密钥，
   无法找回”；高级选项（数据目录）折叠。
2. **设置设备 PIN**：选择验证方案——推荐 *设备 PIN（onboard PIN）*（浏览器访问时会要求
   输入 6 位以上 PIN），或 *仅触摸确认 / clientPIN*；设置 PIN 与确认。
3. **接入浏览器**：调用 `doctor` 探测结果展示平台卡片：
   - Linux：`/dev/uhid` 可用显示绿色“已就绪”；缺 udev 规则时给出一键复制
     `just udev-install` 命令与手动命令，提供“重新检测”按钮；
   - macOS：有虚拟 HID 授权显示“已就绪”；否则说明可安装浏览器扩展桥（或选择仅命令行模拟）；
   - Windows：说明无用户态虚拟 HID，引导安装浏览器扩展桥（原生应用通过本地端口/消息与扩展通信）。
   最后提供“打开 webauthn.io 测试”。

### 5.2 解锁页（保险库已锁定）

- 居中单卡片：Logo、主口令输入框、“解锁”按钮、错误提示（口令错误时抖动 + 重试冷却）。
- 显示“忘记口令？只能重置保险库（将清空所有通行密钥）”，链接到重置确认。
- 解锁前不暴露任何凭据数量/域名（隐私）。

### 5.3 安全页

- **验证方案**：设备 PIN（onboard） / clientPIN / 仅触摸确认；显示 PIN 是否已设置、
  剩余重试次数；按钮“修改 PIN”（clientPIN 模式禁用并解释原因）。
- **自动锁定**：从未/5 分钟/15 分钟（默认）/30 分钟/1 小时；可选择“锁屏/休眠时立即锁定”。
- **浏览器接入**：与向导第 3 步相同，可随时“重新检测”；显示当前传输列表
  （`虚拟 HID · linux-uhid` / `浏览器扩展桥 · 127.0.0.1:xxxx` / `离线`）。
- **重置保险库**：危险区，输入 `RESET` 确认，说明后果。

### 5.4 活动记录

- 时间线列表，最多保留最近 200 条（本地）；每条：时间、动作（注册 / 登录 / 拒绝 /
  PIN 失败 / 删除通行密钥 / 修改 PIN）、RP 域名、结果图标。
- 顶部筛选：全部 / 注册 / 登录 / 安全事件；可按域名搜索。
- 不记录 PIN、私钥等敏感数据。

### 5.5 设置页

- 语言：简体中文 / English（默认跟随系统，可覆盖）。
- 关闭窗口时：最小化到托盘（默认） / 退出程序。
- 开机自启动（各平台 autostart 注册）。
- 通知：认证请求 / 结果。
- 数据：显示数据目录、打开目录、导出加密备份（复制 `vault.dat` 并提示口令）。
- 关于：版本、构建、许可证。

### 5.6 托盘

- 左键单击：显示主窗口；右键菜单：`打开 LibrePass` / `锁定` / `安全密钥状态：已就绪`（禁用项）
  / `退出 LibrePass`。
- Tooltip：`LibrePass — 3 个通行密钥 · 安全密钥已就绪 · 已解锁/已锁定`。
- 认证请求到达且窗口不可见：托盘图标闪烁/系统通知。

### 5.7 概览页（可选，第二期）

- 状态卡片：保险库（已解锁/锁定 + 最近解锁时间）、安全密钥通道（HID/扩展桥/离线）、
  PIN 状态、通行密钥总数。
- 最近 5 条活动；快捷按钮“测试浏览器接入”“打开通行密钥列表”。

### 5.8 硬件设备（LibreKey 上位机，已实现 M1）

把兄弟项目 LibreKey 的板卡管理集成在主窗口内，不另起程序；后端逻辑在独立
crate `librepass-hardware`（不依赖 GPUI，可单测）。

- **布局**：主从分栏（IDE 风格）——顶部标题与“刷新”；左栏 340px 固定滚动区，
  依次为**状态概览**（USB 探针 / 固件产物 / 串口 / 烧录引擎四格指标）、**固件目标**
  （9 款板卡列表，行含状态圆点、名称、状态文字、传输说明，点击选中高亮）、
  **工程与工具链**（工程路径、内嵌引擎版本与能力、USB 调试探针）；右栏为所选板卡
  的**串口监视**（顶部：端口、波特率、状态、启停与控制台）、**板卡详情**（大标题、家族与状态 pill、主操作“烧录固件/重新烧录/烧录中…”与
  “取消烧录”、ESP32 串口提示、四格元信息：烧录引擎 / 目标芯片 / Rust 目标 / 固件包、
  固件产物块含路径/大小/时间或构建配方、进度条含步骤与已用时/百分比）、**烧录日志**。
- **工程与引擎**：显示 LibreKey 工程路径（`--librekey-root` / `LIBREKEY_ROOT`，
  默认 `../librekey`）、内嵌烧录引擎（`probe-rs` 0.32 / `espflash` 4.7，编译进
  程序，无需安装外部 CLI）与当前 USB 上可见的调试探针（WCH-Link / ST-Link /
  CMSIS-DAP / J-Link）；右侧“刷新”重新探测探针、固件与串口。
- **固件目标**：9 款板卡（CH32V203、ESP32-C2/C3/C5/C6/C61/H2、STM32F411、RP2040）
  逐行展示传输与板载 UI、固件 ELF（优先最新 `dist/librekey-*`，其次
  `target/<triple>/release`，显示相对路径 / 大小 / 构建时间）、所用内置引擎与
  烧录按钮；未构建时提示对应的 librekey `just` 配方。
- **烧录**（进程内库调用，不启动子进程）：CH32V203 / STM32F411 / RP2040 走
  `probe-rs` 会话（按内置目标名 `auto_attach` → ELF 下载并校验 → 内核复位；
  WCH-Link 由 probe-rs 原生驱动，无需 `wlink`）；六款 ESP32 走 `espflash`
  （串口 115200 连接 → 读取晶振频率 → 用 librekey 分区表构建 ESP-IDF 镜像 →
  写入、校验并自动复位）。进度以行流式进入日志控制台，支持清空与取消（库调用
  不可中途打断，取消在阶段间生效）；ESP32 烧录前会自动停止占用同一串口的监视。
- **串口监视**（右栏顶部）：列出全部串口（USB 设备在前，显示 VID:PID 与产品名，标注 USB，
  单选行可滚动、自动刷新），波特率固定为固件使用的 115200；开始/停止后逐行显示
  控制台输出（`\n` 或 `\r` 分行，每行带 `mm:ss` 相对时间戳并去除 ANSI 颜色码，
  ESP32 USB Serial/JTAG 或 C2 UART0）；支持暂停/继续、复制、清空；烧录日志同样支持
  复制、清空与行数显示，并在下方展示“最近烧录”记录（板卡、结果、耗时、产物或错误）。
- **环境自检**（左栏“固件目标”下方）：后台线程检查本机环境并显示在侧栏卡片——LibreKey
  工程目录与版本（`Cargo.toml` `[workspace.package]` + `.git/HEAD` 短 commit，不调用
  git）、`rustc` / `cargo` 是否可用（同时查找 `PATH` 与 `~/.cargo/bin`，Finder 启动的
  应用也能找到）、四类构建目标（riscv32imc / riscv32imac / thumbv7em / thumbv6m）是否
  已安装、ESP32 分区表是否存在、`just`（可选）；缺失项给出可复制的修复命令
  （`rustup target add ...`），面板右上角显示“全部就绪 / 缺少 N 项”与“重检”。顶栏
  “刷新”也会重新检查。环境信息同时写入“复制验收报告”的“## 环境自检”一节。
- **诊断与验收**（右栏板卡详情下方）：**芯片信息**块——probe-rs 板（CH32V203 /
  STM32F411 / RP2040）点击“读取芯片信息”在后台线程读取目标名、内核数量与类型、
  内核状态（Halted/Running/Sleeping/LockedUp/Shutdown 等）以及出厂 UID（STM32F411
  `0x1FFF_7A10`、CH32V203 `0x1FFF_F7E8`，RP2040 无 UID）；ESP32 系列提示走串口
  控制台。**Bring-up 验收清单** 5 项：固件产物（自动）、烧录成功（本次会话记录自动）、
  USB 枚举（`nusb` 扫描 `1209:0002` / `1209:0003` / `303a:1001`，显示产品名与序列号；
  ESP32-C2 不适用）、芯片信息或串口输出（自动）、板载功能（人工标记通过/撤销）。
  底部“复制验收报告”把板卡信息、清单、芯片信息与 USB 设备导出为 Markdown 到剪贴板。
- **固件构建**：板卡详情主按钮旁新增“构建固件 / 重新构建”，直接在 LibreKey 工程里
  执行 `cargo build --release --target <triple>`（ESP32 追加
  `--no-default-features --features <chip>`，成功后把 `librekey-esp32` 复制为各芯片名
  `librekey-esp32c2/c3/c5/c6/c61/h2`；与 `just` 配方等价，无需安装 `just`）。构建在
  后台线程流式输出到右栏底部**构建日志**（状态点、行数、复制、清空、已编译 crate 数
  与耗时），支持“停止构建”（杀掉 cargo 进程）；完成后自动刷新产物列表与验收清单。
  构建与烧录互斥。`librepass-hardware` 的产物查找同时识别 `target/<triple>/release`
  下的裸二进制名（cargo 实际输出），修复未打包时显示“未构建”的问题。
- **认证器管理**（右栏“串口监视”下方）：左侧设备列表枚举 FIDO HID（`hidapi` 过滤
  usage page `0xF1D0` / usage `0x01`，匹配 LibreKey `1209:0002` / `1209:0003`），支持
  “扫描设备”与“读取状态”（后台线程）。状态块显示固件版本（`vX.Y.Z`）、CTAP 版本与
  扩展、传输（USB/BLE/NFC）、选项摘要（PIN / alwaysUv / rk / largeBlobs / 强制改 PIN）、
  最小 PIN 长度、常驻凭据数与 PIN 重试次数。操作区：PIN 管理（当前 PIN / 新 PIN 两个
  掩码输入框，“设置 PIN”在未设置时可用、“修改 PIN”在已设置时可用）与设备配置
  （开启/关闭 alwaysUv、设置最小 PIN 长度 4–63 +“强制下次修改 PIN”开关）。所有写操作
  走内置 CTAPHID（64 字节 HID 报告）与 CTAP2 clientPIN（PIN/UV Auth Protocol 1：
  ECDH P-256 + AES-256-CBC 零 IV + HMAC-SHA-256 16 字节截断）和 authenticatorConfig
  （`toggleAlwaysUv` / `setMinPINLength`）；PIN 仅用于本次请求、成功后立即清空，输入框
  以 `•` 掩码。固件未实现 credentialManagement（`0x0A`），因此不提供凭据枚举/删除。
- **BLE 配对**（认证器管理下方）：ESP32 系列仅提供 BLE GATT（服务 `0xFFFD`），配对为
  LE Secure Connections：当前固件为 Just Works（`NoInputNoOutput`，无配对码，系统允许配对请求后自动加密绑定）；旧版 KeyboardOnly 固件才显示 6 位配对码（经 USB 串口输入开发板）。
  卡片内**主机蓝牙（扫描 / 连接）**直接驱动系统蓝牙适配器（`librepass-hardware::ble_host`，
  基于 `btleplug`：macOS CoreBluetooth / Linux BlueZ / Windows WinRT）：
  - “扫描设备”开启 8 秒扫描，按广播名 `LibreKey-*` 或 `0xFFFD` 服务过滤，列出名称 /
    地址 / RSSI / `FIDO 0xFFFD` 标记；串口收到 `discovery window open for 60 s` 或
    `BLE advertising` 时自动开始扫描（已连接时不扫）。
  - 选中设备点击“连接”：connect（15 秒）→ `discover_services` → 校验 FIDO 服务与特征
    `fidoControlPoint`(F1D0FFF1) / `fidoStatus`(F1D0FFF2) /
    `fidoControlPointLength`(F1D0FFF3) / `fidoServiceRevisionBitfield`(F1D0FFF4，要求
    FIDO2 位 `0x20`) → 读取控制点长度与版本位图 → 订阅 `fidoStatus` 通知 → 发送 FIDO
    `PING`（载荷 `librepass-ble`）验证加密链路。鉴权特征首次访问时由系统发起配对：
    Just Works 固件无需配对码（系统允许配对请求后自动加密绑定，直接等待 PING 验证），
    订阅/写入等待配对完成最长 45/60 秒；只有固件发出 Passkey Entry 提示时才显示
    “配对码”输入行（系统显示 6 位码时输入并经串口写入开发板）；Linux/Windows 可能需先
    在系统蓝牙设置中允许配对。
  - 链路状态块显示名称、地址、`MTU / ControlPointLen / Rev` 与验证状态（“等待链路加密 /
    PING 验证…”→“链路已验证 · RTT x ms”），失败时显示错误与可操作提示（安全类错误
    说明 Just Works 无需配对码、允许系统配对即可，若系统显示 6 位码再输入；超时类提示
    按 BOOT / 靠近设备）。“断开”中止连接任务、停止通知泵并断开外设。
  - 链路验证后“读取认证器状态”经后台线程调用 `manage::read_status_ble`：以 FIDO `MSG`
    帧把 CTAP2 请求按 `min(ControlPointLength, MTU-3)` 分片写入 `fidoControlPoint`，
    并从 `fidoStatus` 通知按序列号重组响应（忽略 `KEEPALIVE` 并顺延 10 秒超时，
    `ERROR` 帧映射为可读错误）；状态块复用认证器管理的展示组件。`manage` 层抽出
    `CtapChannel`（`CtapHidChannel` 走 USB HID 64 字节报告，`BleCtapChannel` 走 FIDO BLE
    `MSG` 帧），PIN / alwaysUv / 最小 PIN 等 `run_action_ble` 同样可用。
  - 后台线程持单线程 Tokio 运行时与唯一适配器事件流，命令经无锁通道下发、事件
    （`Ready / Scan / Devices / Connecting / Connected / Verified / Failed /
    Disconnected / Error`）由 UI 每帧轮询，不阻塞渲染；模型数据 `BleLinkInfo` 记录
    连接参数与验证标记。
  - 阶段状态机仍由串口日志驱动（`LibreKey: discovery window open for 60 s`、
    `BLE advertising`、`enter 6-digit pairing passkey`、`enter 6 digits`、
    `passkey entry timed out/cancelled`、`BLE host connected (pairing/bonded)`、
    `BLE pairing complete/failed`、`BLE disconnected`、
    `authenticator reset, BLE bonds cleared`）：未开始 / 发现窗口（60 秒倒计时 + 进度
    条，广播开始时保持倒计时）/ 广播中 / 等待配对码（仅旧版 Passkey Entry 固件，自动
    聚焦输入框）/ 主机已连接 / 已配对 / 配对失败 / 配对超时；显示当前目标广播名
    （`LibreKey-C2/C3/C5/C6/C61/H2`）、最近事件与相对时间。Just Works 固件从主机已连接
    直接到已配对，不出现配对码输入行。需要配对码时输入 6 位数字后按 Enter 或点击
    “发送配对码”，经已打开的 `SerialSession::write` 写入 `"<码>\r"`（串口监视需开启且
    未暂停）；串口日志仅记录“已通过串口发送 6 位配对码”，不回显配对码。跨平台差异见
    `docs/platforms.md`。
- **UI pump 重入保护（macOS）**：`spawn_ui_pump` 在窗口存活时改用 `update_in`（内部
  `try_borrow_mut`）；若 macOS 在输入事件派发（App 已被可变借用）期间重入主队列任务，
  本次 tick 直接跳过并在 16 ms 后重试，不再触发 `RefCell already borrowed` panic/abort。
  窗口隐藏到托盘（无窗口句柄）时仍走普通 `update` 路径；`window_alive` 原子标记由
  `open_window_for` / `hide_to_tray` 维护。
- **键盘路由与并发安全**：硬件页的文本输入（配对码 / 当前 PIN / 新 PIN / 最小长度）
  由 `AppView::on_key_down` 优先转交 `HardwarePage::handle_key`（Esc 失焦、Enter 提交、
  Backspace 删除、仅接收可打印 ASCII 并按字段限制长度）。macOS 上 IOKit 枚举不可并发：
  `librepass-hardware` 用进程级 `lock_hardware_enum()` 串行化 `list_ports`、
  `list_debug_probes`、`usb_devices`、`list_fido_devices` 与 `HidTransport::open`；
  烧录或认证器操作进行中时暂停周期性刷新与设备重扫，避免与活动设备会话重叠。
- 不要求连接硬件即可查看引擎、固件产物、串口与 FIDO 设备列表；烧录/串口/配对结果由用户
  在真实板卡上验收。

---

## 6. 状态与视觉规范

### 6.1 连接状态矩阵

| 状态 | 顶部栏 chip | 说明 |
|------|-------------|------|
| Linux UHID 已创建 | 绿 `安全密钥已就绪 · linux-uhid` | 浏览器可枚举到 LibrePass |
| Linux 缺权限/udev | 橙 `需要安装 udev 规则` → 点击跳转安全页 | 认证器仍可离线使用 |
| macOS 无授权 | 橙 `虚拟 HID 未授权` | 引导扩展桥或说明需 Apple 授权 |
| Windows | 灰 `未连接浏览器` / 蓝 `扩展桥已连接` | 引导安装扩展 |
| TCP 桥（开发者选项） | 灰 `TCP bridge 127.0.0.1:3210` | 默认隐藏，设置里开启 |
| 保险库已锁定 | 灰 `已锁定` | 认证请求会被要求先解锁 |

### 6.2 颜色与字体

| Token | 深色（默认） | 用途 |
|-------|--------------|------|
| `bg` | `#0B0F14` | 窗口背景 |
| `surface` | `#121821` | 侧边栏 / 面板 |
| `card` | `#161D27` | 卡片 |
| `border` | `#243041` | 分隔线 / 描边 |
| `text` | `#E6EDF5` | 主文字 |
| `muted` | `#8A98AB` | 次要文字 |
| `accent` | `#63D2FF` | 主按钮 / 选中态 |
| `ok` | `#74E0A4` | 成功 / 已连接 |
| `warn` | `#F2C46D` | 需要注意 |
| `danger` | `#FF6B6B` | 删除 / 拒绝 |

- 浅色主题：`bg #F5F7FA`、`surface #FFFFFF`、`text #16202C`、`accent #0A84C8`（二期）。
- 字体：系统 UI 字体（PingFang SC / 微软雅黑 / Noto Sans CJK）；凭据 ID、日志等宽字体
  `ui-monospace`。
- 圆角：卡片 12px、按钮/输入框 8px；间距 4px 网格；动效 120–160ms ease-out。

### 6.3 空态与错误

- 无通行密钥：插画 + “还没有通行密钥” + “在浏览器访问 webauthn.io，选择安全密钥，LibrePass 会弹窗让你确认” + 测试按钮。
- 解锁失败：“口令不正确”（不区分用户不存在）；连续失败 5 次后按钮冷却 3 秒。
- 认证超时：弹窗关闭，主窗口 toast“请求已超时，已自动拒绝”。

---

## 7. 技术落地映射

现有代码中可复用的部分与新增部分：

| 层 | 现状 | 产品 GUI 需要的调整 |
|----|------|----------------------|
| `librepass-core` | 认证器、保险库、WebAuthn、TCP/UHID/HID | 直接复用；补充活动记录的数据结构（可选） |
| `librepass-sim` | `Sim` 控制器（设备线程、命令通道、事件）、`tray`、GPUI 视图 | **抽离** `Sim` 的设备线程 + 命令/事件通道为独立运行时模块（如 `librepass-runtime`），sim 与产品 app 共用；产品 app 用 `Prompt` 回调/事件替代板级 `Touch/Pin` 屏幕状态 |
| `librepass-desktop`（新增） | — | 主窗口、向导、解锁、认证确认弹窗、安全/活动/设置页、托盘、单实例、自启动 |
| 浏览器扩展桥 | 未实现 | Windows / macOS 无虚拟 HID 时的主机通道：本地回环端口（或原生消息）+ 浏览器扩展拦截 `navigator.credentials`，转发到 `librepass-core` 的 WebAuthn 流程 |

模块建议：

```
crates/
  librepass-core/      协议 + 保险库 + 传输（已有）
  librepass-runtime/   认证器运行时：设备线程、命令/事件、传输生命周期、锁状态（从 sim 抽取）
  librepass-desktop/   产品 GPUI 应用（bin: librepass-desktop）
  librepass-sim/       开发者模拟器（保留，复用 runtime）
```

GPUI 组件复用 `gpui-kit`：`div` 布局、`overflow_y_scrollbar`、`ClipboardItem`、
`on_window_should_close`、`ActivationPolicy`、`defer`；托盘继续使用 `tray-icon` 0.28
（Linux `ksni` 无 GTK）。

认证确认弹窗的实现方式：产品 app 的 `Platform` 实现不再驱动 OLED/键盘，而是把
`Prompt::Touch/Pin` 转成“待确认事件”发送给 UI；UI 弹窗收集用户决定后通过命令通道
回传（允许/拒绝、PIN 字符串）。与会话超时保持一致（核心 `UP_TIMEOUT_MS`）。

---

## 8. 分期实现建议

> 进度：**M1 已落地**（`librepass-runtime` 抽离 + `librepass-desktop`：三栏主窗口、
> 通行密钥列表/搜索/详情/复制/删除确认、活动记录、安全页修改 PIN、设置页、托盘常驻、
> Linux 自动虚拟 HID，以及基于 `PresenceSignal` 的认证确认 / PIN 弹窗）。
> 仍属后续阶段：首次启动向导与口令解锁页、自动锁定、浏览器扩展桥、浅色主题与 i18n。

| 阶段 | 内容 | 验收 |
|------|------|------|
| M1 骨架 | `librepass-runtime` 抽离；主窗口三栏布局 + 通行密钥列表/详情/删除/复制；托盘常驻；Linux 自动 UHID 状态展示 | `just desktop` 可启动，已有凭据可查看/删除，托盘可显示/隐藏 |
| M2 认证闭环 | 认证确认弹窗（注册/登录/PIN/拒绝/超时）、通知与置前、活动记录、首次启动向导与解锁页 | Chrome（Linux UHID）访问 webauthn.io 完成注册与登录，弹窗确认与 PIN 生效 |
| M3 安全与跨平台 | 安全页（PIN 修改、自动锁定、重置）、设置页、浏览器接入向导；Windows/macOS 扩展桥协议落地；浅色主题与 i18n | 三平台可构建；Linux 完整浏览器流程；Windows 通过扩展桥演示 |

---

## 9. 与当前 `librepass-sim` 的差异一览

| 维度 | `librepass-sim`（保留） | `librepass-desktop`（本设计） |
|------|--------------------------|-------------------------------|
| 目的 | 验证固件/板级交互 | 日常使用的软件安全密钥 |
| 主界面 | 虚拟 4×3 键盘 + OLED + 控制台 | 通行密钥列表 + 详情 + 状态栏 |
| 认证确认 | 在 OLED 上看提示、按虚拟键 `#`/`*`、键入 PIN | 居中的确认弹窗 + 主/次按钮 + 内联 PIN |
| PIN 概念 | 模拟按键输入 | 安全页设置/修改，弹窗内直接输入 |
| 凭据管理 | 列表仅复制/移除 | 搜索、详情、复制 ID/用户名、删除确认、活动记录 |
| 托盘 | Show / Quit | 打开 / 锁定 / 状态 / 退出 |
| 定位 | 开发者工具 | 产品 |