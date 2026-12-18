# 浏览器端到端测试

用**真实的 Chrome** 驱动 LibrePass 模拟器的 passkey 功能。Web 端是一个模拟的依赖方（RP）站点：
后端是 [anycms-user](../../../anycms-rs/anycms-user) 的 WebAuthn 实现，前端是 React。
浏览器和认证器之间没有任何替身——CTAPHID 帧真的经过内核的 uhid / hidraw：

```text
Chrome ══ DevTools pipe ══ 测试 ══ 虚拟键盘 ══ Sim ──/dev/uhid──▶ 内核
  ║                           ▲                                 ║ hidraw
  ╚══ HTTP（React 站点 + anycms-user）══▶ RP 服务                 ║
  ▲                                                                 ║
  ╚═════════ CTAP2，经虚拟 FIDO HID 设备 ═══════════════════════════╝
```

测试同时扮演两端：在设备一侧读 OLED 状态、按虚拟键盘（`#` 确认、`*` 拒绝、输入 PIN），
在 Web 一侧点击 React 页面，并断言依赖方最终得出的结论。

## 组成

| 位置 | 内容 |
|---|---|
| anycms-user 的 `webauthn_e2e` example | 模拟 RP 后端：anycms-user（内存 SQLite、预置 `admin / admin123`）+ 托管下面这个站点。属于 anycms-user 仓库（`crates/anycms-user/examples/webauthn_e2e.rs`），本仓库不复制一份 |
| `web/` | React + Vite 测试站点：密码登录、绑定 Passkey / 安全密钥 / 免用户名 Passkey、Passkey 登录、免用户名登录 |
| `../crates/librepass-sim/tests/e2e_uhid/` | 测试本体（Rust）：启动 RP、模拟器、Chrome，驱动并断言 |

被验证的 Web 端就是 anycms-user 自己的示例：本仓库只提供测试站点和测试代码。测试直接运行
anycms-user 构建出的 example，anycms-user 的检出位置取自 `LIBREPASS_E2E_ANYCMS_USER`，
默认是 `../../anycms-rs/anycms-user`（相对本仓库根目录，即与 LibreKey 工作区并列）。cargo
重新链接 example 时会先删掉旧二进制（同时开着 IDE 跑 clippy 就会碰到），`just e2e-rp` 因此
还在 `target/e2e/` 留一份副本给测试兜底。
example 单独运行时默认托管本仓库的 `e2e/web/dist`。

## 前置条件

* Linux，且当前用户能读写 `/dev/uhid` 以及虚拟设备生成的 `/dev/hidraw*`
  （`just udev-install`；systemd 自带的 `60-fido-id.rules` 也会给活动桌面会话授权）。
* Google Chrome / Chromium（可用 `LIBREPASS_E2E_CHROME` 指定路径）。
* `Xvfb`：每个用例在自己的 X 显示上开 Chrome，互不干扰，也不占你的桌面。
  没有 Xvfb 时使用当前的 `DISPLAY`（窗口会弹出来）。
* `xdotool`：Chrome 自己的 WebAuthn 对话框不归 DevTools 协议管，只能用按键和鼠标点击去应付。
* `pnpm`（构建测试站点）和能访问 `r404` registry 的 cargo（构建 anycms-user 的 example）。

## 运行

```sh
just e2e                 # 构建站点与 anycms-user 的 example，然后跑全部用例（串行）
just e2e discoverable    # 额外参数透传给 cargo test
```

从 anycms-user 仓库也能触发同一套测试（`just webauthn-e2e`）。

产物（RP 日志、Chrome 日志、失败截图）在 `target/tmp/<用例名>/`。

### 自己动手试

想在自己的浏览器里试（看模拟器窗口、试测试没覆盖的操作），开两个终端：

```sh
just e2e-serve    # 终端 1：构建站点与 RP，跑在前台（Ctrl+C 结束）
just e2e-uhid     # 终端 2：启动模拟器，并把它的 passkey 暴露成虚拟 FIDO HID 设备
```

然后打开 `http://localhost:9087/app/`（账号 `admin / admin123`）。设备上的提示在模拟器窗口里
用鼠标点键盘回答：`#` 确认、`*` 拒绝、输入 PIN。RP 每次启动都是空库，`e2e-uhid` 每次也用一个
全新的保险库（首次绑定时要设 PIN），所以两边一起重启才是干净的从头开始。关闭模拟器窗口只是
收进托盘、设备还在，退出用托盘菜单的 Quit。端口可以改：`just e2e-serve --port 9088`。

在 Chrome 的对话框里别急着按 Enter：设备回复之前显示的不是账户选择器（见下面
「Chrome 自己的对话框」），这时 Enter 选中的是当时带焦点的那一项。

## 覆盖的流程

| 用例 | 设备上的操作 | 断言 |
|---|---|---|
| 绑定 Passkey → Passkey 登录 | 首次设置 PIN（输两遍）+ 触摸；登录时输入 PIN + 触摸 | 注册结果 `UP\|UV\|AT`、`transports: ["usb"]`；RP 列出激活因素；登录拿到 admin 的会话 |
| 安全密钥作二步验证 | 同上 | 密码登录返回 WebAuthn 挑战，触摸后拿到会话 |
| 免用户名登录 | 输入 PIN + 触摸，再点击 Chrome 账户选择器的 Continue | RP 仅凭断言识别出 admin，并带回 `userHandle` |
| 在设备上拒绝 | 设置 PIN，注册时按 `*` | 页面 `NotAllowedError`，没有因素被激活；之后可重新绑定（复用已设的 PIN） |
| 重复绑定同一设备 | 无（设备直接回 `CTAP2_ERR_CREDENTIAL_EXCLUDED`） | 页面 `InvalidStateError`，设备没有打扰用户 |

## Chrome 自己的对话框

有三种情况 Chrome 不会自己把结果交给页面，而是在浏览器 UI 里等人（DevTools 够不着，
测试用 `xdotool` 替用户操作）：

* **免用户名登录**：账户选择器（"Use a saved passkey for …"），点击 Continue 选中账户；
* **在设备上拒绝**：Chrome 把设备的 `CTAP2_ERR_OPERATION_DENIED` 理解为「内置 UV 失败」，
  因为设备在 onboard PIN 模式下声明了 `clientPin: false`，于是弹出「PIN required —
  Set up a new PIN」；Esc 取消后请求以 `NotAllowedError` 结束；
* **重复绑定**：Chrome 提示 "You already registered this device"；Esc 关闭后请求以
  `InvalidStateError` 结束。

### 等设备回复之后再操作

设备回复之前，Chrome 显示的是它的另一张 sheet，带焦点的控件各不相同：机制选择器
（"Use a phone or tablet / USB security key"，焦点在「Use a phone or tablet」行），
或者 "Turn on Bluetooth?"（默认按钮是「Turn on」）。账户选择器要等设备回复之后才替换上来。
所以这段时间里的 Enter 会选中别的机制，测试也不在设备应答完之前去碰对话框
（`support/mod.rs` 的 `DIALOG_SETTLE`）。

选账户用点击而不用 Enter：Continue 相对窗口的位置是固定的，而同一个位置在另外几张 sheet 上
是空白，或者正是机制选择器的「USB security key」行——点早了无害；Enter 选中的则是当时带
焦点的任意一个控件。

Chrome 的对话框还有一层输入保护（Chromium 的 `DefaultInputProtectionPolicy`）：sheet 切换之后、
以及上一次点击之后的一小段时间内（系统双击间隔，通常 500 ms）的点击会被丢弃，
**被丢弃的点击也算一次输入**，所以间隔比它短的连点永远到不了按钮。测试因此先等
`DIALOG_SETTLE` 再点，没生效就把间隔加倍再试（见 `BrowserAction::ContinueAccount`）。

设备回复得很慢时（实测约 9 秒；6 秒还不会），Chrome 会先切到 "Use your security key"，
等约 11 秒后向设备发第二个请求（设备再要求输一遍 PIN 并触摸），然后才显示账户选择器。
测试对此不需要特别处理：设备第二次应答完之后重新等待，再点一次。
