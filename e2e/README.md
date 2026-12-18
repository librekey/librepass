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

| 路径 | 内容 |
|---|---|
| `rp/` | 模拟 RP 后端：anycms-user（内存 SQLite、预置 `admin / admin123`）+ 托管 `web/dist`。独立的 cargo 项目 |
| `web/` | React + Vite 测试站点：密码登录、绑定 Passkey / 安全密钥 / 免用户名 Passkey、Passkey 登录、免用户名登录 |
| `../crates/librepass-sim/tests/e2e_uhid/` | 测试本体（Rust）：启动 RP、模拟器、Chrome，驱动并断言 |

`rp/` 故意不进 LibrePass 的 workspace：anycms-user 依赖私有 registry `r404` 和一棵很大的依赖树。
anycms-user 的位置写在其 `Cargo.toml` 里（相对路径，默认与本仓库并列检出）。

## 前置条件

* Linux，且当前用户能读写 `/dev/uhid` 以及虚拟设备生成的 `/dev/hidraw*`
  （`just udev-install`；systemd 自带的 `60-fido-id.rules` 也会给活动桌面会话授权）。
* Google Chrome / Chromium（可用 `LIBREPASS_E2E_CHROME` 指定路径）。
* `Xvfb`：每个用例在自己的 X 显示上开 Chrome，互不干扰，也不占你的桌面。
  没有 Xvfb 时使用当前的 `DISPLAY`（窗口会弹出来）。
* `xdotool`：Chrome 自己的 WebAuthn 对话框不归 DevTools 协议管，只能用按键去应付。
* `pnpm`（构建测试站点）和能访问 `r404` registry 的 cargo（构建 RP）。

## 运行

```sh
just e2e            # 构建站点与 RP，然后跑全部用例（串行）
just e2e discoverable   # 额外参数透传给 cargo test
```

产物（RP 日志、Chrome 日志、失败截图）在 `target/tmp/<用例名>/`。

## 覆盖的流程

| 用例 | 设备上的操作 | 断言 |
|---|---|---|
| 绑定 Passkey → Passkey 登录 | 首次设置 PIN（输两遍）+ 触摸；登录时输入 PIN + 触摸 | 注册结果 `UP\|UV\|AT`、`transports: ["usb"]`；RP 列出激活因素；登录拿到 admin 的会话 |
| 安全密钥作二步验证 | 同上 | 密码登录返回 WebAuthn 挑战，触摸后拿到会话 |
| 免用户名登录 | 输入 PIN + 触摸，再在 Chrome 的账户选择器里按 Enter | RP 仅凭断言识别出 admin，并带回 `userHandle` |
| 在设备上拒绝 | 设置 PIN，注册时按 `*` | 页面 `NotAllowedError`，没有因素被激活；之后可重新绑定（复用已设的 PIN） |
| 重复绑定同一设备 | 无（设备直接回 `CTAP2_ERR_CREDENTIAL_EXCLUDED`） | 页面 `InvalidStateError`，设备没有打扰用户 |

## Chrome 自己的对话框

有三种情况 Chrome 不会自己把结果交给页面，而是在浏览器 UI 里等人（DevTools 够不着，
测试用 `xdotool` 替用户按一个键）：

* **免用户名登录**：账户选择器（"Use a saved passkey for …"），Enter 选中账户；
* **在设备上拒绝**：Chrome 把设备的 `CTAP2_ERR_OPERATION_DENIED` 理解为「内置 UV 失败」，
  因为设备在 onboard PIN 模式下声明了 `clientPin: false`，于是弹出「PIN required —
  Set up a new PIN」；Esc 取消后请求以 `NotAllowedError` 结束；
* **重复绑定**：Chrome 提示 "You already registered this device"；Esc 关闭后请求以
  `InvalidStateError` 结束。

按键必须等对话框完全出现之后再发：账户选择器出现之前到达的 Enter 会让它失去默认焦点，
之后的 Enter 都不起作用（见 `support/mod.rs` 的 `DIALOG_SETTLE`）。
