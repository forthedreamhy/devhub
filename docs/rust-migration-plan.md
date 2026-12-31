# DevHub Python → Rust 完整重写方案

## 1. 项目现状盘点

现有项目是一个轻量级本地/内网项目管理平台，核心后端约 1,400 行 Python 3 代码（12 个模块），配套 10 个 Python `unittest` 集成测试文件与 1 个 Node.js 前端测试文件：

| 现有文件 | 行数 | 职责 |
| :--- | ---: | :--- |
| `server.py` | 696 | HTTPS 服务（TLS 1.2+）、HTTP→HTTPS 跳转、SQLite 初始化/迁移、认证会话、静态资源与全部业务路由 |
| `defects.py` | 144 | 缺陷管理（增改删、流转权限、最多 5 张图片 BLOB 魔数校验、事件历史） |
| `weekly_export.py` | 133 | 纯代码生成周报汇总 `.xlsx`（OOXML + ZIP、东亚宽度无损续行、防公式注入、打印配置） |
| `reporting.py` | 120 | 进度汇报发布、站内通知、任务待汇报提醒与逾期统计 |
| `credential_crypto.py` | 71 | RSA-OAEP-SHA256 + AES-256-GCM 一次性凭据加密信封与私钥生成 |
| `app_config.py` | 70 | `config.json` 加载、校验、`base_url` 解析与相对路径归一化 |
| `weekly.py` | 66 | 研发周报下发、提交、已读与统计 |
| `account_roles.py` | 51 | 六角色多选模型、菜单权限、旧库表迁移与触发器维护 |
| `work_items.py` | 42 | 统一“我的代办”（研发任务、周报、进度汇报、缺陷）聚合与排序 |
| `generate_dev_cert.py` | 38 | 生成本机自签名 X.509 开发证书（`localhost` / `127.0.0.1` / `::1`） |
| `availability.py` | 24 | 研发人员排期冲突计算（未完成/逾期任务 + 可选未闭环缺陷） |
| `task_validation.py` | 19 | 研发任务名称/说明字符白名单与长度校验 |
| `index.html` / `client_credentials.js` / `favicon.*` | 485 | 单页前端与浏览器端 Web Crypto 凭据加密（Rust 重写期间保持零改动复用） |

> **已知基线问题**：commit `befe3424` 在 `index.html` 新增 `const BASE_PATH=__DEVHUB_BASE_PATH_JSON__;` 后，未在 `test_frontend.cjs` 注入该占位符替换，导致当前直接运行 `node test_frontend.cjs` 报 `ReferenceError: __DEVHUB_BASE_PATH_JSON__ is not defined`。在 Phase 0 可按需顺带修复测试桩。

---

## 2. 目标技术栈（纯 Rust、零系统运行时依赖、单二进制分发）

| 领域 | 推荐 Crate | 选型理由 |
| :--- | :--- | :--- |
| 异步运行时 & Web | `tokio`, `axum`, `tower-http` | 类型安全路由、简洁状态共享、提取器清晰 |
| HTTPS (TLS 1.2+) | `axum-server` (`tls-rustls`), `rustls`, `rustls-pemfile` | 纯 Rust TLS 栈，无 OpenSSL 系统动态库依赖，跨平台编译稳定 |
| SQLite | `rusqlite` (`bundled`) | 内置 SQLite 源码编译，直接支持同步事务 `BEGIN IMMEDIATE`、外键、触发器与现有 `project.db` 100% 兼容 |
| 密码哈希 | `scrypt`, `subtle`, `rand`, `hex` | 精确匹配 `N=16384 (log_n=14), r=8, p=5, dklen=64` 与旧格式 `p=1` |
| 混合加密信封 | `rsa` (`sha2`, `pem`), `aes-gcm`, `sha2`, `base64` | 与浏览器 Web Crypto API（`RSA-OAEP-SHA256` + `AES-256-GCM`）完全互通 |
| 证书与密钥生成 | `rcgen`, `rsa` | 内置 CLI 子命令替代 `generate_dev_cert.py` 与 `credential_crypto.generate_key` |
| 序列化与配置 | `serde`, `serde_json`, `clap`, `url`, `percent-encoding` | 严格复刻 `config.json` 与 CLI 参数校验 |
| 时间与正则 | `chrono`, `regex` | 精确处理 `+08:00` 时区、ISO 日期与 Unicode 汉字白名单 |
| Excel 导出 | `zip`, `quick-xml`, `unicode-width` | 零外部依赖复刻 `weekly_export.py` OOXML 与东亚宽度分块 |

---

## 3. 目标目录与模块映射

```text
Cargo.toml
src/
  main.rs                 # CLI 入口（--config / --port / --open-browser 及证书/密钥生成子命令）
  lib.rs                  # 暴露 AppState / Router / init_db 供集成测试直接调用
  config.rs               # <- app_config.py
  db.rs                   # <- server.py init_db / connect / 事务与幂等迁移
  auth.rs                 # <- server.py scrypt 哈希/升级、Bearer Token、会话撤销
  crypto.rs               # <- credential_crypto.py（RSA-OAEP-SHA256 + AES-256-GCM）
  cert.rs                 # <- generate_dev_cert.py
  password_policy.rs      # <- password_policy.py
  roles.rs                # <- account_roles.py
  task_validation.rs      # <- task_validation.py
  reporting.rs            # <- reporting.py
  weekly.rs               # <- weekly.py
  weekly_export.rs        # <- weekly_export.py
  defects.rs              # <- defects.py
  work_items.rs           # <- work_items.py
  availability.rs         # <- availability.py
  http/
    mod.rs                # Router 组装、base_url 前缀剥离、308 尾斜杠跳转、公共响应头
    redirect.rs           # <- HTTPSRedirectHandler（GET 302、写入 403）
    static_files.rs       # index.html 模板替换、client_credentials.js、favicon.*
    routes/
      auth.rs             # /api/auth/public-key, /api/login, /api/logout, /api/me, /api/account/change-password
      users.rs            # /api/users, /api/users/:id, /api/users/:id/delete
      projects.rs         # /api/projects*, /api/projects/:id/modules, /api/modules*
      tasks.rs            # /api/tasks*, /api/deleted-tasks, /api/data
      reporting.rs        # /api/report-requests*, /api/notifications
      weekly.rs           # /api/weekly-requests* (含 /export)
      defects.rs          # /api/bugs*
      dashboard.rs        # /api/todos, /api/developer-availability
tests/
  api_compat.rs           # 覆盖原 10 个 Python 测试文件的端到端黑盒集成测试
```

---

## 4. 完整 HTTP 接口契约清单

所有接口在配置 `base_url` 时需同时支持带 `base_path` 前缀与反向代理剥离前缀后的路径；除公开静态资源、`/api/auth/public-key`、`/api/login`、`/api/logout`、`/api/me` 外，均需登录鉴权；`must_change_password=1` 时除 `/api/me`、`/api/logout`、`/api/account/change-password` 外一律返回 `403` 且含 `code: "PASSWORD_CHANGE_REQUIRED"`。

### 公开与认证接口
- `GET /`（命中精确 `BASE_PATH` 时 `308` 跳转 `BASE_PATH/`）、`/favicon.svg`、`/favicon.ico`、`/client_credentials.js`
- `GET /api/auth/public-key`
- `POST /api/login`（拒绝明文 `username`/`password`）
- `POST /api/logout`
- `GET /api/me`（携带失效 Token 返回 `401`，未携带返回 `{"user": null}`）
- `POST /api/account/change-password`（加密报文，成功后撤销该用户全部 Token）

### 业务查询接口（GET）
- `GET /api/data[?task_scope=mine|all]`
- `GET /api/todos`
- `GET /api/notifications`
- `GET /api/developer-availability?start=YYYY-MM-DD&end=YYYY-MM-DD&include_bugs=1|0&only_idle=1|0`
- `GET /api/users`（仅管理员）
- `GET /api/deleted-tasks`（仅管理员）
- `GET /api/bugs`、`GET /api/bugs/:id`
- `GET /api/weekly-requests/:id`
- `GET /api/report-requests/:id`

### 业务写入接口（POST）
- 账号：`/api/users`、`/api/users/:id`、`/api/users/:id/delete`（密码走 `encrypted_password`）
- 项目与模块：`/api/projects`、`/api/projects/:id`、`/api/projects/:id/delete`、`/api/projects/:id/modules`、`/api/modules/:id`、`/api/modules/:id/delete`
- 任务与进度：`/api/tasks`、`/api/tasks/:id`、`/api/tasks/:id/updates`、`/api/tasks/:id/accept`、`/api/tasks/:id/delete`
- 汇报通知：`/api/report-requests`、`/api/report-requests/:id/read`
- 周报：`/api/weekly-requests`、`/api/weekly-requests/:id/submit`、`/api/weekly-requests/:id/read`、`/api/weekly-requests/export`
- 缺陷：`/api/bugs`、`/api/bugs/:id`、`/api/bugs/:id/delete`

---

## 5. 关键边界细节（迁移避坑清单）

1. **`scrypt` 输出长度**：Python `hashlib.scrypt` 默认 `dklen=64`（128 位十六进制串），Rust `scrypt::Params::new(14, 8, 5, 64)` 必须显式设为 64 字节；登录旧哈希 `<salt>:<digest>`（`p=1`）成功时自动升级为 `scrypt$16384$8$5$...`。
2. **一次性凭据事务**：`credential_crypto::decrypt` 必须在 `BEGIN IMMEDIATE` 事务内查出并立即 `DELETE` 该 `challenge_id` 后再提交；即便后续解密或密码校验失败也不可重放。
3. **WebCrypto 互通验证**：务必在集成测试中调用 `node` 运行真实 `client_credentials.js` 加密测试报文并提交给 Rust `/api/login`，验证跨语言协议 100% 一致。
4. **SQLite 触发器与历史迁移**：保留 `user_roles_insert`、`user_roles_primary_update` 触发器、`assignments` 复合主键升级、四角色表升级六角色表、`bugs.severity='阻塞' -> '严重'`、`weekly_entries.content` 回填与 `users.must_change_password` 升级逻辑，且 `init_db` 多次执行完全幂等。
5. **时区与日期口径**：`reporting::parse_time` 对无时区 ISO 时间按 `+08:00` 处理；`work_items::date_deadline` 按当天 `23:59:59+08:00` 计算；`availability` 逾期未完成任务/缺陷在查询区间覆盖今天时仍算占用。
6. **周报 `.xlsx` 导出细节**：东亚字符宽度 `W`/`F` 计 2、`\t` 计 4、其余计 1，`width=40, max_lines=18` 无损分块（保留换行符在上一块末尾）；单元格统一 `t="inlineStr"`，先清理 XML 1.0 非法控制字符，再转义 `_x([0-9A-Fa-f]{4})_` 为 `_x005F_x$1_`；响应头同时提供 `filename` 与 `filename*=UTF-8''...`。
7. **图片上传魔数校验**：仅允许 PNG / JPEG / GIF87a / GIF89a / WebP（RIFF+WEBP），单张 <= 5 MiB、单个缺陷最多 5 张；编辑缺陷时按 `id` 增量保留或删除图片。
8. **HTTP 安全响应头**：所有 JSON 响应均带 `Cache-Control: no-store`、`X-Content-Type-Options: nosniff`；`401` 带 `WWW-Authenticate: Bearer realm="development-management"`。

---

## 6. 分阶段实施路线与验收标准

### Phase 0：云端基线核验与 Rust 工程初始化
- 运行 `.venv/bin/python -m unittest discover -p "test_*.py" -v` 记录全量通过基线；排查并修复 `test_frontend.cjs` 的 `__DEVHUB_BASE_PATH_JSON__` 测试桩。
- 创建 `Cargo.toml` 与基础模块骨架，通过 `cargo check`、`cargo clippy --all-targets -- -D warnings`、`cargo fmt --check`。

### Phase 1：配置、SQLite 迁移、密码/加密协议、TLS 与认证
- 实现 `config`、`db`、`auth`、`crypto`、`password_policy`、`cert`、`http/redirect`、`http/static_files` 与认证路由。
- **验收**：覆盖 `test_bootstrap.py`、`test_credentials.py` 及 `test_server.py` 中 TLS/跳转/Token/密码升级全部场景，含 Node `client_credentials.js` WebCrypto 真实互通测试。

### Phase 2：账号角色、项目、模块、研发任务与进度
- 实现 `roles`、`task_validation` 及 `/api/users*`、`/api/projects*`、`/api/modules*`、`/api/tasks*`、`/api/deleted-tasks`、`/api/data`。
- **验收**：覆盖 `test_account_roles.py`、`test_menu_access.py`、`test_task_validation.py`、`test_server.py` 全部场景。

### Phase 3：进度汇报、周报、统一待办与周报 `.xlsx` 导出
- 实现 `reporting`、`weekly`、`work_items`、`weekly_export` 及对应路由。
- **验收**：覆盖 `test_reporting.py`、`test_weekly.py`、`test_weekly_export.py` 全部场景（含长文本无损校验与 OOXML 结构检查）。

### Phase 4：缺陷管理与人员排期
- 实现 `defects`、`availability` 及对应路由。
- **验收**：覆盖 `test_defects.py` 全部场景（含图片魔数校验、原子回滚与排期重叠边界）。

### Phase 5：全量兼容回归、性能验证与交付切换
- 使用现有 Python 版生成的 `project.db` 启动 Rust 服务做无损升级回归。
- 运行 `cargo fmt --check`、`cargo clippy --all-targets -- -D warnings`、`cargo test`、`cargo build --release` 与 `node test_frontend.cjs`。
- 更新 `start.ps1`、`start.bat`、`README.md`，并与用户确认后再决定是否归档或移除旧 `.py` 文件。
