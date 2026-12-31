# DevHub 仓库协作规范（Python → Rust 重写）

## 1. 当前目标

本仓库正在将现有 Python 3 后端（`server.py` 及 11 个业务模块）完整重写为单二进制 **Rust** 服务。

- 详细架构、模块映射、API 契约与分阶段路线见 `docs/rust-migration-plan.md`。
- 在 Rust 版本完全通过全部回归与兼容性验证前，**保留现有 Python 源码与全部测试作为行为对照基线**，不要提前删除旧文件。

## 2. 云端环境与校验命令

Antigravity Remote Agents 会通过 `.agents/environment.json` 自动运行 `.agents/setup-env.sh`，预装 Rust stable（`rustc` / `cargo` / `clippy` / `rustfmt`）与 Python `.venv`（含 `cryptography`）。

- 若非交互 Shell 未自动命中 `cargo`，先执行：`source "$HOME/.cargo/env"`。
- **Rust 校验**（建立 `Cargo.toml` 后每次阶段交付必跑）：
  ```bash
  cargo fmt --check
  cargo clippy --all-targets -- -D warnings
  cargo test
  ```
- **Python 基线测试**（对照现有行为）：
  ```bash
  .venv/bin/python -m unittest discover -p "test_*.py" -v
  ```
- **前端逻辑测试**：
  ```bash
  node test_frontend.cjs
  ```
  > 注：基线 commit `befe3424` 在 `index.html` 引入 `__DEVHUB_BASE_PATH_JSON__` 后未同步更新 `test_frontend.cjs` 的测试桩，Phase 0 修复或适配时需保持前端实际运行时语义不变。

## 3. 不可破坏的兼容性契约

1. **SQLite 兼容**：
   - 使用相同数据库文件 `project.db`，开启 `PRAGMA foreign_keys = ON`。
   - 保持现有全部表名、字段名、约束、索引、触发器（`user_roles_insert`、`user_roles_primary_update`）及幂等旧库升级逻辑，能够无损打开现有 Python 版创建的 `project.db`。
2. **配置与启动兼容**：
   - 完整兼容 `config.json`（`host`、`port`、`base_url`、`http_redirect_port`、`bootstrap_admin`、`auth.token_ttl_seconds`、`tls`、`login_encryption`）及相对配置文件目录的路径解析规则。
   - 支持 `--config`、`--port`、`--open-browser` 及端口占用顺延最多 10 个端口的启动行为。
3. **安全协议与前端零改动互通**：
   - 密码哈希格式：`scrypt$16384$8$5$<16B-salt-hex>$<64B-digest-hex>`（`dklen=64`），兼容验证旧 `<salt>:<digest>`（`N=16384, r=8, p=1`）并在登录成功后自动升级。
   - 登录/改密/账号重置密文信封必须与 `client_credentials.js`（Web Crypto API）100% 互通：`RSA-OAEP-SHA256`（PKCS#8 PEM >= 2048 bit，下发 DER SPKI Base64）+ `AES-256-GCM`（12 字节 IV，AAD 为 `challenge_id` UTF-8 字节），`challenge_id` 一次性消费即删。
   - 强制 TLS 1.2+；明文 HTTP 端口对 GET 返回 302 跳转 HTTPS，对写入方法返回 403 JSON；Bearer Token 仅保存 SHA-256 十六进制摘要。
4. **静态资源与接口契约**：
   - 直接复用 `index.html`、`client_credentials.js`、`favicon.svg`、`favicon.ico`，保留 `__DEVHUB_BASE_PATH__` / `__DEVHUB_BASE_PATH_JSON__` 替换、`base_url` 路径剥离与无尾斜杠 `308` 重定向。
   - 保持现有 JSON 字段名、HTTP 状态码（`200`/`302`/`308`/`400`/`401`/`403`/`404`/`409`）、中文状态枚举和错误语义。
5. **纯 Rust 周报 `.xlsx` 导出**：
   - 不依赖外部命令行工具，保持 `inlineStr`（防公式注入）、`_xHHHH_` 转义、长文本无损分块续行（`max_lines=18`、`ht<=409`）、冻结首行首列与打印区域设置。

## 4. 安全底线

- 严禁将任何私钥、证书、数据库文件、Token 或密码提交进 Git 仓库（`certs/`、`project.db` 已在 `.gitignore` 中忽略）。
