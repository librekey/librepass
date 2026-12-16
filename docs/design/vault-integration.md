# 条目保险箱（zkv 整合）设计

> 状态：已落地（2026-12-17）。数据层 `crates/librepass-vault`，桌面端「保险箱」页，
> CLI `librepass items …`。上游来源：[`../zkv`](https://github.com/Liangdi/zkv) 0.3.1（MIT）。

## 1. 定位与边界

LibrePass 现在有两个**彼此独立**的加密文件，共享同一个桌面端、同一个主口令：

| 文件 | 默认位置 | 内容 | 格式 | KDF / AEAD |
|------|----------|------|------|------------|
| `vault.dat` | 数据目录 | CTAP2 状态快照（PIN、resident 通行密钥、签名计数） | `LPRV`（由 `librekey-core` 定义） | PBKDF2-HMAC-SHA256 + AES-256-GCM |
| `items.zkv` | 与 `vault.dat` 同目录 | 密码 / 笔记 / 卡片 / Wi-Fi / SSH / 银行 / 身份 / 邮箱等条目、TOTP | `ZKV1`（原样兼容 zkv） | Argon2id（64 MiB / t=3 / p=4）+ XChaCha20-Poly1305 |

不把条目塞进 `vault.dat` 的原因：

- `vault.dat` 明文是 `librekey-core::State` 快照，大小受 `MAX_STATE_LEN` 限制（当前
  3328 字节，还会随上游调整），格式由 CTAP2 协议层定义，不是通用文档存储；
- 条目模型包含模板字段、SQLite + FTS5 全文索引、TOTP 密钥，与认证器状态语义完全不同；
- 保持 `.zkv` 格式原样兼容意味着已有的 zkv 保险库文件可以直接被 LibrePass 打开，
  不需要迁移，zkv CLI 也能读写 LibrePass 保存的文件（已做双向兼容测试）。

## 2. 复用与裁剪（zkv → librepass-vault）

| zkv 模块 | 处理 |
|----------|------|
| `crypto.rs`（Argon2id + XChaCha20-Poly1305、header） | 原样移植 |
| `vault.rs`（`.zkv` header/创建/解锁/保存/改口令） | 原样移植 |
| `db.rs`（内存 SQLite、FTS5、旧 schema `data` 列迁移） | 原样移植（bundled SQLite） |
| `model.rs`（`Item`/`Field`/`FieldKind`、8 个内置模板） | 原样移植 |
| `store.rs` / `search.rs` | 原样移植 |
| `totp.rs`（RFC 6238，HMAC-SHA1 / 30 s / 6 位） | 原样移植 |
| `clipboard.rs`（复制后 20 秒清空） | 原样移植 |
| `cli.rs` 的密码生成 | 移植为 `password::generate_password` |
| `cli.rs` / `app.rs` 的 otpauth 解析 | 移植为 `otpauth::parse_otpauth` / `resolve_totp_secret` |
| `cli.rs` 的 JSON 导出/导入 | 收敛为 `Vault::export_json` / `import_json`（兼容 envelope、`Vec<Item>`、旧 zkv 行数组） |
| `ui.rs`（ratatui TUI）、`app.rs`（终端控制器） | 不移植，改由 GPUI 保险箱页承载 |
| `agent.rs`（口令缓存守护进程） | 不移植；桌面端在内存中保持解锁会话，M3 解锁/自动锁定统一处理 |

新增 `session.rs::Vault`：解锁一次后缓存 `MasterKey`，所有条目写操作复用该密钥重新加密
（不重复跑 Argon2id）；`change_passphrase` 重新派生盐与密钥并原子重写。

## 3. 桌面端（`librepass-desktop`）

侧边栏新增「保险箱」（`Page::Vault`，位于 通行密钥 与 活动记录 之间），代码在
`crates/librepass-desktop/src/ui/vault_page.rs`：

- **解锁 / 创建**：`items.zkv` 与通行密钥保险库共用主口令。启动时带 `--passphrase`
  / `LIBREPASS_PASSPHRASE` 且文件存在则自动解锁；文件不存在则创建；无口令时页面显示
  口令输入卡片（「解锁保险箱」/「创建保险箱」），Enter 提交。
- **列表**：FTS 搜索（`/` 聚焦，输入即查询）、模板筛选 chips（全部 + 8 个内置模板）、
  收藏星标、首字母头像、摘要（首个非空文本字段）。
- **详情**：模板中文名、字段卡片（常见字段名中文化）；Secret 字段默认掩码、可切换显示；
  非空字段可复制（写入系统剪贴板并 20 秒后自动清空）；TOTP 字段实时显示 6 位验证码
  （`123 456` 分组）与剩余秒数，每秒刷新；收藏 / 编辑 / 删除（删除有确认弹窗）。
- **新建 / 编辑**：`n` 或「＋ 新建」打开展示 8 个模板的选择弹窗；编辑器单行输入，Tab /
  Shift+Tab 切换输入框，Enter 保存，Esc 取消；Secret 字段提供「生成 20 位」按钮
  （CSPRNG，排除易混淆字符）；TOTP 字段接受 Base32 密钥或 `otpauth://` 链接，保存前
  归一化为纯 Base32，非法密钥拒绝保存并提示。
- 每次增删改都会重新加密并原子落盘；页面左下角有 3 秒操作提示（保存/复制/删除等）。

桌面端启动参数新增 `--items-vault PATH`；默认值为 `vault.dat` 同目录下的 `items.zkv`
（`librepass-core::config::items_vault_path`）。设置页同时展示两个文件路径。

## 4. CLI（`librepass items …`）

`librepass-cli` 的新特性 `items`（默认开启）增加以下子命令，操作与桌面端同一个
`items.zkv` 文件（默认数据目录，`--file PATH` 可覆盖）：

| 命令 | 说明 |
|------|------|
| `items init` | 创建空保险箱（默认 Argon2id 参数） |
| `items ls [--json] [-q Q] [-t TPL] [--favorite]` | 列表 / FTS 查询 / 模板 / 收藏筛选 |
| `items get <id> [-f FIELD] [--json]` | 查看条目；`-f totp` 返回当前验证码，`-f password` 返回原值 |
| `items otp <id>` | 打印当前 6 位 TOTP |
| `items add --title T --template TPL [--set k=v …] [--gen-password[=LEN]] [--otpauth URI\|SECRET] [--favorite]` | 新建条目 |
| `items rm <id>` | 删除条目 |
| `items export [-o FILE]` / `items import [-i FILE]` | JSON 备份导出（stdout 或文件）/ 导入（文件或 stdin） |
| `items gen [LEN] [--no-symbols] [--no-ambiguous]` | 生成随机口令（无需保险箱） |

口令来自全局 `--passphrase` / `LIBREPASS_PASSPHRASE`，TTY 下缺失时隐藏输入提示。

### 构建约束

`librepass-vault` 依赖 `rusqlite` 的 `bundled`（编译 SQLite C 源码），因此交叉编译/交叉
`cargo check` CLI 与桌面端需要目标平台的 C 编译器。`librepass-cli` 把该依赖放在默认
特性 `items` 中，`just check-linux` 使用 `--no-default-features` 继续完成 core + 通行密钥
CLI 的三目标类型检查；`just check-sim-windows` 只检查模拟器（不依赖 SQLite）。
Windows 上 `db.rs` 的临时明文文件使用 `windows-sys` ACL 收紧为仅当前用户可读。

## 5. 安全与兼容性说明

- **格式兼容夹具**：`crates/librepass-vault/tests/fixtures/zkv-0.3.1-vault.zkv` 由上游
  `zkv 0.3.1` CLI 生成（`init` + 3 个条目，含 password/otpauth、note、card），口令
  `librepass-fixture-passphrase`；`tests/interop.rs` 用它验证解锁、字段、TOTP、FTS
  （Secret 不被索引）与错误口令拒绝。
- **反向兼容**：设置 `ZKV_BIN=/path/to/zkv` 时，`upstream_zkv_reads_our_vault` 测试让
  zkv CLI 读取 LibrePass 写出的保险库并核对内容（本次已用 zkv 0.3.1 跑通）。
- **临时明文**：zkv 的 `Vault::save` 通过 `VACUUM INTO` 把 SQLite 快照写到 0600 临时
  文件后读回内存再加密、删除；沿用上游实现。后续可改为 SQLite 内存序列化接口，
  彻底消除明文临时文件。
- **概念区分**：UI/文档统一把 `vault.dat` 里的 WebAuthn 通行密钥叫「通行密钥」，
  把 `items.zkv` 里的条目叫「保险箱」。

## 6. 测试

- `librepass-vault`：72 个单元测试（crypto/vault/db/model/store/search/totp/密码生成/
  otpauth）+ 6 个集成测试（上游夹具兼容、搜索与错误口令、落盘往返、删除/收藏/导入
  导出/改口令、otpauth、可选的上游 CLI 互读）。
- `librepass-desktop`：保险箱页面逻辑测试（标签/掩码/摘要/筛选、编辑器新建→编辑
  TOTP otpauth→非法密钥拒绝→重开持久化→删除、空标题拒绝）。
- `librepass-cli`：`tests/items_cli.rs` 端到端覆盖 init/add/ls(查询/模板/收藏/JSON)/
  get/otp/export/import/rm、错误口令、未知模板与 `--gen-password` 校验、`items gen`。