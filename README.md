# DevHub

> 轻量级本地 / 内网项目管理平台（纯 Rust 单二进制服务 + 内置 SQLite + 纯 Rust TLS 1.2+）  
> Lightweight local / intranet project management platform (pure-Rust single binary + bundled SQLite + TLS 1.2+)

[中文文档](#中文文档) | [English Documentation](#english-documentation)

---

<a id="中文文档"></a>
## 中文文档

### 1. 项目简介

**DevHub** 是一款面向研发团队的轻量级本地/内网项目管理平台，采用纯 **Rust**（`axum` + `rustls` + 内置 `rusqlite`）构建，单二进制即可运行，无需安装外部数据库、Python 或系统 OpenSSL 动态库，静态前端页面直接复用，开箱即用。

核心功能包括：

- **六角色多选权限模型**：支持 `管理员`、`项目经理`、`研发经理`、`研发`、`需求`、`测试` 六种角色，单一账号可同时拥有多个角色，角色变更对已有登录会话即时生效。管理员拥有全部权限（含账号管理）；其余角色默认共享 10 项业务菜单查看权限并按服务端规则校验写入权限。
- **顶层全局项目切换与多级模块树维护（支持 YAML 导入 / 导出）**：以“项目”为最顶层上下文，顶部全局**「当前项目」**切换器一键切换整个工作空间（总览、研发任务、缺陷管理、进度记录自动按当前项目联动），新建缺陷、快速录入与新建任务默认归属当前项目，无需重复选项目；每个项目独立维护一套多级模块树（最多 6 级，支持手动增删改子节点、父级重命名自动级联路径、不同父节点下允许同名子节点），并支持类似 `.yml` 层级文件的实时预览、增量合并/全量覆盖导入（`POST /api/projects/{id}/modules/import`）与一键导出（`GET /api/projects/{id}/modules/export`）；删除模块保留任务与缺陷并置空归属；删除项目在同一 SQLite 事务中原子备份任务并级联清理关联数据。
- **研发任务、进度追踪与验收**：任务按“开发人 / 验收人”多选分组；任务名称与说明实施前后端一致的字符白名单与长度校验（50 / 500 字）；进度更新支持历史记录（说明最多 200 字）、100% 快捷完成、验收人专属验收及重新打开自动清除原验收状态；删除任务自动归档至“已删任务”。
- **进度汇报通知**：支持按单项目或所有项目发布汇报任务，自动去重并保存发布时任务快照；支持站内未读数、待汇报标记、逾期补报与逾期统计。
- **研发周报与纯 Rust `.xlsx` 导出**：自动下发给全部有效 `研发` 角色账号；管理员可多选（最多 100 份）已全部填写的周报合并导出 `.xlsx`。导出完全由纯 Rust 生成标准 OOXML，支持 `inlineStr` 防公式注入、`_xHHHH_` 转义、长文本按东亚宽度无损分块续行（行高 ≤ 409pt）、冻结首行首列、横向分页与重复表头打印。
- **轻量极速缺陷管理与纯 Rust `.xlsx` 导出**：贴近在线表格手感——严重程度改为**「严重 / 一般 / 轻微」三个直选勾选框**（告别下拉框，少点一次）；所属模块按多级树形缩进直接勾选，并支持一键打开当前项目的模块维护弹窗；顶部「单行极速录入条」默认归属当前项目、支持回车 3 秒建单与直接粘贴/拖拽截图；弹窗内支持任意位置 `Ctrl+V` 贴图、拖拽上传、研发直选标签、记忆上次模块/研发与「保存并继续新建」连续录入；默认「未关闭」状态胶囊栏 +「只看与我相关」一键筛选、列表直展最新处理说明并支持直接点开多图灯箱与复制 `#bugs/<id>` 直达链接；标题上限 100 字、说明选填（上限 2000 字），「开始处理 / 提交待验证 / 验收通过」支持一键免二次确认流转（仅「驳回」必填原因并二次确认），支持将筛选后的缺陷列表一键导出纯 Rust `.xlsx` 表格；图片附件最多 5 张（单张 ≤ 5MB，严格校验 PNG / JPEG / GIF / WebP 魔数）存入 SQLite。
- **人员排期与统一“我的代办”**：按起止日期计算有效研发人员的未完成及逾期任务/缺陷占用情况；“我的代办”统一聚合研发任务、周报、进度汇报与缺陷事项。
- **端到端纵深安全机制**：
  - 强制 **TLS 1.2+**；明文 HTTP 端口对 `GET`/`HEAD` 归一化路径后返回 `302` 跳转 HTTPS，对写入方法返回 `403 JSON`；全站响应附带 `Strict-Transport-Security`、`Content-Security-Policy`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Permissions-Policy` 与 `X-Content-Type-Options: nosniff`。
  - 密码采用独立随机盐 `scrypt` 哈希（`N=16384, r=8, p=5, dklen=64`），登录时自动将旧格式 `<salt>:<digest>` 升级为新格式，并对不存在账号执行等时校验防用户名枚举；内存中密钥与明文凭据缓冲区通过 `zeroize` 在作用域结束时主动清零。
  - 登录、改密及管理员新建/重置密码均通过浏览器原生 Web Crypto API（`client_credentials.js`）使用 **RSA-OAEP-SHA256 + AES-256-GCM** 一次性加密信封传输，凭据消费即删，内置按 IP 滑动窗口限流、连续失败临时锁定（`429` + `Retry-After`）、挑战表容量上限与路由级请求体大小限制（认证 `64 KiB` / 常规 `256 KiB` / 缺陷图片上传 `40 MiB`）。
  - 随机 Bearer Token 仅在服务端保存 SHA-256 摘要，支持活跃会话自动滑动续期（`POST /api/auth/refresh`）与单账号活跃会话数上限（默认 20 个，超限自动淘汰最旧会话），改密/重置/删号时自动撤销关联会话；Unix 下自动收敛 `project.db` 权限为 `0600`、启动校验私钥文件权限并输出防日志注入的 `[AUDIT]` 安全审计日志。
- **极致性能、高可用与交互体验**：
  - SQLite **WAL 并发模式** + 16 MiB 页缓存 + 64 MiB `mmap_size` + RAII 连接池 + 复合索引 + 定时后台维护（清理过期会话/挑战、`PRAGMA optimize`、WAL 被动检查点），全量读写路由与批量周报导出零 N+1 并通过 `spawn_blocking` 与异步工作线程解耦；优雅响应 `SIGINT`/`SIGTERM` 并在退出前执行 `PRAGMA wal_checkpoint(TRUNCATE)`。
  - 静态资源启动预渲染常驻内存，SPKI 公钥与 OOXML 样式表启动预计算缓存，支持强 `ETag` / `304 Not Modified` 及全站 `gzip` / `br` 透明压缩；提供只读无状态健康探针 `GET /healthz`；Release 构建启用 Thin-LTO 与符号裁剪。
  - 后台 30 秒轻量轮询 `/api/notifications`（不打断滚动与表单输入）；支持顶栏一键刷新、密码显隐切换与实时复杂度检查清单、文本框实时字数统计、周报与新建缺陷本地草稿自动暂存与一键清空（登出自动清空）、搜索 150ms 防抖、`/` 快捷聚焦搜索框、`Ctrl+Enter` / `Cmd+Enter` 快捷提交弹窗表单及弹窗焦点自动恢复。
- **移动端深度自适应体验**：完整适配平板与手机端（`≤ 760px` / `≤ 540px`），支持 `viewport-fit=cover` 全面屏安全区、顶栏抽屉式汉堡菜单（侧边栏滑出不挤压主内容）、状态胶囊栏单行横向滑动、手机端可折叠「⚡ 极速录入条」、三列直选严重程度勾选框、多级模块树自适应缩进与 iOS 防自动缩放输入体验。
- **纯 Rust Windows 桌面客户端（`windows-client/`）**：独立单文件 `devhub-client.exe`（零 Electron 体积膨胀），通过本地安全回环网关（`127.0.0.1`，W3C 安全上下文保障 Web Crypto 原生运行）+ Edge/Chrome 无地址栏应用窗口（`--app`）提供类原生桌面体验：内置 **TLS 1.2+ 与 TOFU SHA-256 证书指纹固定**（告别内网自签名证书红色告警，证书异常变更时主动拦截告警）、原生 Win32 系统托盘图标与右键菜单、单实例防多开互斥锁、Windows 开机自动启动开关、`Ctrl+,` / `F9` 一键切换团队服务器或托管本机 `devhub.exe` 单机服务。

---

### 2. 单机部署与使用

#### 环境要求

- 从源码构建需安装 Rust stable 工具链（`rustc` / `cargo`）及 C 编译器（用于编译内置 SQLite）。
- 编译完成后得到的 `devhub`（Windows 为 `devhub.exe`）为独立可执行文件，运行时无需外部依赖。

#### 2.1 编译二进制

```bash
cargo build --release
```

生成的可执行文件位于 `target/release/devhub`（Windows 为 `target\release\devhub.exe`）。

#### 2.2 生成本地证书与登录加密私钥（首次部署）

`certs/` 目录已在 `.gitignore` 中忽略，严禁将私钥或证书提交至代码仓库。首次启动前使用内置子命令一键生成（不会覆盖已有文件）：

```bash
./target/release/devhub generate-cert --directory certs
./target/release/devhub generate-login-key --output certs/login-private-key.pem
```

> 正式生产环境请将 `certs/localhost.pem`、`certs/localhost-key.pem` 替换为域名对应的受信任 CA 证书并在 `config.json` 中配置路径。

#### 2.3 启动服务

**Linux / macOS 一键启动**（若无可执行文件会自动编译，若缺少证书会自动生成）：

```bash
./start.sh
```

**Windows 一键启动**：双击 `start.bat` 或在 PowerShell 中运行：

```powershell
.\start.ps1
```

**手动指定参数启动**：

```bash
./target/release/devhub \
  --config config.json \
  --db project.db \
  --static-root . \
  --port 8443
```

支持的命令行参数与环境变量：

| 参数 | 环境变量 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `--config` | `DEVHUB_CONFIG` | `config.json` | 配置文件路径；TLS 与登录私钥的相对路径相对该文件所在目录解析 |
| `--port` | — | 读取 `config.json`（默认 `8443`） | 覆盖 HTTPS 端口；若端口被占用，自动顺延尝试最多 10 个连续端口 |
| `--db` | `DEVHUB_DB_PATH` | 配置文件同目录 `project.db` | SQLite 数据库文件路径 |
| `--static-root` | `DEVHUB_STATIC_ROOT` | 当前工作目录 | 前端静态文件（`index.html`、`client_credentials.js`、`favicon.*`）目录 |
| `--open-browser` | — | `false` | 启动后自动在默认浏览器打开地址 |
| — | `DEVHUB_BOOTSTRAP_PASSWORD` | 未设置（回退至初始用户名） | 可选：空库首次初始化管理员时指定强初始密码（须满足密码复杂度规则） |

#### 2.4 从旧 Python 版无缝迁移

Rust 版与原 Python 版共享 100% 兼容的 `project.db` 数据库结构和 `config.json` 配置格式：

1. 停止旧 `server.py` 进程并备份原 `project.db`。
2. 直接使用 Rust 版 `devhub` 指向原有 `config.json`、`certs/` 与 `project.db` 启动即可。
3. 已有账号、密码哈希（含旧 scrypt 哈希）、任务、周报、缺陷和图片均无损保留，不会触发默认密码重置。

#### 2.5 首次登录

仅当数据库中尚无任何账号时，服务会自动创建 `config.json` 中 `bootstrap_admin` 指定的管理员账号（默认账号 `admin`，初始密码可通过环境变量 `DEVHUB_BOOTSTRAP_PASSWORD` 指定，否则回退为账号同名）。首次登录必须先修改密码（8–64 位，不含空白字符，须同时包含字母、数字和特殊字符），修改完成后会撤销旧会话并要求使用新密码重新登录。

---

### 3. Docker 部署与使用

仓库内置多阶段构建 `Dockerfile`、`docker-compose.yml`、默认容器配置 `docker/config.docker.json` 与自动初始化入口脚本 `docker/entrypoint.sh`：

- 容器以非 root 用户（`devhub`, UID `10001`）运行，`docker-compose.yml` 默认启用 `read_only: true` 只读根文件系统、`tmpfs: /tmp`、`cap_drop: [ALL]` 与 `no-new-privileges:true` 最小权限加固。
- 所有持久化数据集中保存在 `/data` 卷中：`/data/config.json`、`/data/project.db`、`/data/certs/`。
- 首次启动时若 `/data` 中缺少配置文件或证书/私钥，入口脚本会自动生成；后续重启直接复用已有数据。
- 内置 HTTPS `HEALTHCHECK` 探测只读端点 `/healthz`（零写入，不污染挑战表），并支持 `SIGTERM` 优雅停机与 SQLite WAL 自动刷盘截断。

#### 3.1 使用 Docker Compose 一键部署（推荐）

```bash
docker compose up -d --build
```

查看运行状态与日志：

```bash
docker compose ps
docker compose logs -f devhub
```

访问地址：

- HTTPS：`https://<服务器IP>:8443`
- HTTP 自动跳转：`http://<服务器IP>:8000`（自动 `302` 跳转至 HTTPS）

停止与更新：

```bash
docker compose down
docker compose up -d --build
```

#### 3.2 使用 `docker build` / `docker run` 部署

```bash
# 构建镜像
docker build -t devhub:latest .

# 使用命名卷运行（数据持久化到 devhub_data）
docker run -d \
  --name devhub \
  --restart unless-stopped \
  -p 8443:8443 \
  -p 8000:8000 \
  -e TZ=Asia/Shanghai \
  -v devhub_data:/data \
  devhub:latest
```

若希望直接挂载宿主机目录（便于自定义 `config.json`、替换受信任 TLS 证书或导入已有 `project.db`）：

```bash
mkdir -p ./devhub-data/certs
# 可选：放入已有 project.db、自定义 config.json 或受信任证书
# 注意确保宿主机目录对容器 UID 10001 可读写
sudo chown -R 10001:10001 ./devhub-data

docker run -d \
  --name devhub \
  --restart unless-stopped \
  -p 8443:8443 \
  -p 8000:8000 \
  -e TZ=Asia/Shanghai \
  -v "$(pwd)/devhub-data:/data" \
  devhub:latest
```

#### 3.3 反向代理子路径部署（Nginx / Caddy 等）

在 `config.json` 中配置 `base_url`：

- 完整公开地址：`"base_url": "https://example.com:9443/devhub"`
- 或仅路径前缀：`"base_url": "/devhub"`

服务同时支持代理原样转发 `/devhub/...` 以及代理先剥离 `/devhub` 再转发 `/` 两种模式；访问无尾斜杠 `/devhub` 时自动返回 `308` 跳转 `/devhub/`。

---

### 4. Windows 桌面客户端（`devhub-client.exe`）

`windows-client/` 是独立维护的纯 Rust Windows 客户端包（不增加主服务端体积或 Docker 镜像依赖），支持两种运行模式：

1. **连接团队服务器模式（HTTPS）**：输入内网/远程 DevHub 地址（支持反向代理子路径如 `https://devhub.company.local/devhub`），首次连接自动固定服务器 TLS 证书的 **SHA-256 指纹（TOFU）**，无需向 Windows 信任根证书存储导入自签名证书，也不会弹出浏览器证书警告；若服务器证书意外更换则主动阻断并提示核验。
2. **本机单机服务模式**：将 `devhub-client.exe` 与 `devhub.exe`（及静态文件）放在同一目录，在客户端设置页切换到「本机单机服务」即可一键无黑框拉起与停止本机 DevHub 服务，退出客户端时自动安全关闭托管进程。

核心安全与桌面特性：

- 仅监听 `127.0.0.1` 随机空闲端口，校验 `Host` 头防御 DNS Rebinding，客户端控制接口（`/__client/api/*`）强制校验会话随机 CSRF Token（`X-DevHub-Client-Token`）。
- 原生 Win32 系统托盘图标（双击打开工作台，右键切换服务器、设置 Windows 开机自启或退出）与单实例互斥锁；工作台内按 `Ctrl+,` / `F9` 或点击右下角 `⚙ 客户端设置` 随时返回配置页。
- 支持命令行参数：`--server <URL>`、`--local`、`--local-port <PORT>`、`--launcher`、`--probe <URL>`（跨平台命令行探测服务器健康与 TLS 指纹）、`--no-tray`。

#### 4.1 在 Windows 本地构建

```powershell
# 仅构建桌面客户端 -> dist\windows\devhub-client.exe
.\windows-client\build-windows.ps1

# 同时打包本机服务端 + 静态资源（便携绿色单机包）-> dist\windows\
.\windows-client\build-windows.ps1 -BundleServer
```

#### 4.2 通过 GitHub Actions 自动构建下载

仓库内置 [`.github/workflows/windows-client.yml`](.github/workflows/windows-client.yml)，每次推送至 `main` 或在 GitHub Actions 页面手动触发 `workflow_dispatch`，会自动在 `windows-latest` 运行格式化检查、Clippy、全部测试，并产出可直接下载解压使用的 `DevHub-Windows-x64.zip`（包含 `devhub-client.exe`、`devhub.exe` 与前端静态资源）。

---

### 5. 配置文件说明（`config.json`）

```json
{
  "host": "127.0.0.1",
  "port": 8443,
  "base_url": "",
  "http_redirect_port": 8000,
  "bootstrap_admin": {
    "username": "admin",
    "name": "管理员"
  },
  "auth": {
    "token_ttl_seconds": 7200
  },
  "tls": {
    "certfile": "certs/localhost.pem",
    "keyfile": "certs/localhost-key.pem"
  },
  "login_encryption": {
    "private_key_file": "certs/login-private-key.pem",
    "challenge_ttl_seconds": 120
  }
}
```

| 字段 | 说明 |
| :--- | :--- |
| `host` | 监听地址（单机默认 `127.0.0.1`，容器或局域网共享设为 `0.0.0.0`） |
| `port` | HTTPS 监听端口（1–65535，默认 `8443`） |
| `base_url` | 反向代理完整 URL 或路径前缀（如 `"/devhub"`），留空表示根路径部署 |
| `http_redirect_port` | 明文 HTTP 跳转端口（默认 `8000`），设为 `null` 可关闭跳转监听 |
| `bootstrap_admin` | 仅空库首次启动时创建的管理员账号（`username` 3–40 位字母/数字/下划线，`name` 1–50 字） |
| `auth.token_ttl_seconds` | Bearer Token 有效期（秒，默认 `7200`） |
| `tls.certfile` / `tls.keyfile` | HTTPS PEM 证书与私钥路径（相对 `config.json` 所在目录解析） |
| `login_encryption.private_key_file` | RSA ≥ 2048 位 PKCS#8 PEM 登录解密私钥路径（与 TLS 私钥独立存放） |
| `login_encryption.challenge_ttl_seconds` | 一次性加密凭据有效期（1–600 秒，默认 `120`） |

---

### 6. 开发与校验命令

```bash
# 服务端 Rust 格式化、静态检查与全量集成测试（含 Node WebCrypto 互通与 Python 旧库兼容性测试）
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# Windows 桌面客户端格式化、静态检查与端到端测试
(cd windows-client && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test)

# 构建发布版服务端单二进制
cargo build --release

# 前端页面逻辑测试（含移动端响应与模块树交互）
node test_frontend.cjs
```

---

<a id="english-documentation"></a>
## English Documentation

### 1. Overview

**DevHub** is a lightweight, self-hosted local/intranet project management platform rewritten in pure **Rust** (`axum` + `rustls` + bundled `rusqlite`). It compiles into a single standalone binary with zero external database, Python, or system OpenSSL runtime dependencies, while preserving 100% database, API, protocol, and static UI compatibility with the original Python version.

Key features:

- **Multi-Role Access Control (6 Roles)**: Supports `admin`, `project_manager`, `dev_manager`, `dev`, `product`, and `test`. Accounts can hold multiple roles simultaneously, and role updates take effect immediately on active sessions. Administrators have full access (including Account Management); all other roles share read access to 10 operational menus with server-side write enforcement.
- **Top-Level Global Project Switcher & Hierarchical Module Trees (YAML Import / Export)**: Project serves as the top-level workspace context via a persistent header **Current Project** switcher—automatically scoping Overview, Tasks, Defects, and Progress Updates while removing redundant project selectors from quick-add, new-bug, and new-task forms. Each project maintains its own multi-level module tree (up to 6 levels, manual root/child CRUD, cascading path renames, identical leaf names allowed under different parents) with live-preview YAML-like `.yml` import (`merge` or `replace` via `POST /api/projects/{id}/modules/import`) and one-click `.yml` export (`GET /api/projects/{id}/modules/export`); module deletion preserves tasks and defects (clearing `module_id`); project deletion atomically archives all tasks and cascades related records in a single SQLite transaction.
- **Development Tasks, Progress & Acceptance**: Assign multiple developers and reviewers per task; shared client/server allow-list validation for task titles (≤ 50 chars) and descriptions (≤ 500 chars); progress update history (notes ≤ 200 chars), 100% completion shortcut, reviewer-only acceptance, and automatic archival to Deleted Tasks.
- **Progress Report Notifications**: Publish single-project or organization-wide progress reporting rounds with deduplicated snapshots, in-app unread badges, stale-maintenance reminders, and overdue tracking.
- **Weekly Reports & Pure-Rust `.xlsx` Export**: Automatically dispatched to all active `dev` accounts. Admins can export up to 100 completed weekly reports into a merged `.xlsx` workbook generated purely in Rust—using `inlineStr` (preventing Excel formula injection), `_xHHHH_` escaping, lossless East-Asian-width line chunking (row height ≤ 409pt), frozen header/date panes, and landscape print layout.
- **Fast, Spreadsheet-Style Defect Tracking & Pure-Rust `.xlsx` Export**: Features direct 3-checkbox severity selection (`严重` / `一般` / `轻微`, replacing dropdown clicks in both modal and quick-add), indented hierarchical module selection with inline **Module Maintenance** access, an inline top quick-add bar scoped to the active project (Enter to submit with instant `Ctrl+V` / drag-and-drop screenshots), modal-wide screenshot paste & drag-and-drop, clickable developer selection chips, automatic memory of last-used module/developers, and **Save & Continue** batch entry; defaults to an `Open` (`未关闭`) status pill bar with live counts and a **Mine Only** toggle, displays latest resolution inline, opens multi-image lightboxes straight from the list, and supports shareable `#bugs/<id>` deep links; relaxes title/description limits (100 / optional 2000 chars) and streamlines 1-click status transitions (auto-defaulting notes for `Pending Verification` / `Closed` without double-confirming passes, while requiring a fresh reason + confirmation for rejections), plus pure-Rust `.xlsx` export of the filtered defect list (`POST /api/bugs/export`); stores up to 5 images per defect (≤ 5 MiB each) in SQLite with strict PNG / JPEG / GIF / WebP magic-byte verification.
- **Developer Availability & Unified "My To-dos"**: Date-range overlap calculation across active/overdue tasks and optional open defects; unified to-do view across tasks, weekly reports, progress reports, and defects.
- **Defense-in-Depth Security**:
  - Enforced **TLS 1.2+**; plaintext HTTP port normalizes leading slashes before `302` redirecting `GET`/`HEAD` requests to HTTPS and returns `403 JSON` for write methods; all HTTPS responses carry `Strict-Transport-Security`, `Content-Security-Policy`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, and `X-Content-Type-Options: nosniff`.
  - Salted `scrypt` password hashing (`N=16384, r=8, p=5, dklen=64`) with automatic login-time upgrade from legacy `<salt>:<digest>` (`p=1`) hashes, constant-time dummy verification on unknown usernames to prevent enumeration, and `zeroize` memory scrubbing for decrypted keys, passwords, and derived digests.
  - Browser Web Crypto API (`client_credentials.js`) hybrid credential envelopes using **RSA-OAEP-SHA256 + AES-256-GCM** with atomic one-use challenges, sliding-window IP rate limits, per-user brute-force lockout (`429` + `Retry-After`), challenge table capacity caps, and per-route request body size limits (`64 KiB` auth / `256 KiB` JSON / `40 MiB` defect image uploads).
  - Random Bearer tokens stored only as SHA-256 hex digests, supporting active session sliding renewal (`POST /api/auth/refresh`), a per-user active session cap (default 20, pruning oldest tokens atomically), automatic revocation on logout/password-change/reset/deletion, Unix `0600` database permissions, startup private-key permission warnings, and log-injection-safe `[AUDIT]` logging.
- **High Performance, Resilience & Polished UX**:
  - SQLite **WAL concurrency mode** + 16 MiB page cache + 64 MiB `mmap_size` + RAII connection pool + composite indexes + periodic background maintenance (expired token/challenge purge, `PRAGMA optimize`, passive WAL checkpoint), with all read/write routes and batched weekly exports offloaded via `spawn_blocking` and clean `SIGINT`/`SIGTERM` graceful shutdown flushing WAL via `PRAGMA wal_checkpoint(TRUNCATE)`.
  - Memory-resident pre-rendered static asset cache, pre-computed SPKI public key & OOXML stylesheet caches, strong `ETag` / `304 Not Modified` revalidation, transparent `gzip` / `br` HTTP compression, read-only `GET /healthz` probe, and Thin-LTO + symbol-stripped release builds.
  - Non-disruptive 30s background polling via `/api/notifications`, header workspace refresh button, accessible password visibility toggles and live password-strength checklist, live character counters on length-limited fields, local `sessionStorage` draft auto-save with one-click clear for weekly reports and new bugs (cleared on logout), 150ms search debounce, `/` shortcut to focus search, `Ctrl+Enter`/`Cmd+Enter` modal form submission, and accessible modal focus restoration.
- **Mobile-First Responsive Experience**: Tailored layouts for tablets and phones (`≤ 760px` / `≤ 540px`) with `viewport-fit=cover` safe-area support, a slide-out off-canvas navigation drawer in the header, single-row horizontally swipeable defect status tabs, collapsible mobile quick-add bar (`⚡ 极速录入条`), full-width 3-column severity checkboxes, adaptive module-tree indentation, and `16px` inputs to prevent iOS Safari zoom.
- **Pure-Rust Windows Desktop Client (`windows-client/`)**: Standalone lightweight `devhub-client.exe` (zero Electron overhead) combining a loopback TLS-terminating gateway (`127.0.0.1`, W3C Secure Context so Web Crypto works natively) with a dedicated frameless Edge/Chrome `--app` window: enforces **TLS 1.2+ with SHA-256 TOFU certificate pinning** (eliminating browser self-signed certificate warnings while alerting on unexpected certificate changes), native Win32 system tray icon & context menu, single-instance mutex, Windows HKCU autostart toggle, `Ctrl+,` / `F9` quick server switcher, and optional local `devhub.exe` server management.

---

### 2. Standalone Deployment & Usage

#### Prerequisites

- To build from source: Rust stable toolchain (`rustc` / `cargo`) and a C compiler (for bundled SQLite).
- The resulting `devhub` / `devhub.exe` binary runs standalone with no external runtime dependencies.

#### 2.1 Build Release Binary

```bash
cargo build --release
```

The binary is output to `target/release/devhub` (Windows: `target\release\devhub.exe`).

#### 2.2 Generate Local TLS Certificate & Login Encryption Key (First Run)

The `certs/` directory is gitignored—never commit private keys or certificates. Generate local development credentials using the built-in CLI subcommands (existing files are never overwritten):

```bash
./target/release/devhub generate-cert --directory certs
./target/release/devhub generate-login-key --output certs/login-private-key.pem
```

> For production, replace `certs/localhost.pem` and `certs/localhost-key.pem` with a CA-signed certificate matching your domain and update `config.json`.

#### 2.3 Run Standalone

**Linux / macOS quick start** (auto-builds if missing and auto-generates missing certs/keys):

```bash
./start.sh
```

**Windows quick start**: Double-click `start.bat` or run in PowerShell:

```powershell
.\start.ps1
```

**Manual CLI invocation**:

```bash
./target/release/devhub \
  --config config.json \
  --db project.db \
  --static-root . \
  --port 8443
```

CLI flags and environment variables:

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--config` | `DEVHUB_CONFIG` | `config.json` | Path to `config.json`; relative TLS/key paths resolve against its parent directory |
| `--port` | — | From `config.json` (`8443`) | Override HTTPS port; retries up to 10 consecutive ports if occupied |
| `--db` | `DEVHUB_DB_PATH` | `project.db` next to config | Path to SQLite database file |
| `--static-root` | `DEVHUB_STATIC_ROOT` | Current working directory | Directory containing `index.html`, `client_credentials.js`, `favicon.svg`, `favicon.ico` |
| `--open-browser` | — | `false` | Open the DevHub URL in the default browser after startup |
| — | `DEVHUB_BOOTSTRAP_PASSWORD` | Unset (falls back to username) | Optional strong initial password for first-time empty-DB admin bootstrap (validated against password policy) |

#### 2.4 Upgrading from Legacy Python `project.db`

The Rust binary opens existing Python-created `project.db` files losslessly:

1. Stop the old `server.py` process and back up `project.db`.
2. Start `devhub` pointing at your existing `config.json`, `certs/`, and `project.db`.
3. All accounts, password hashes (including legacy scrypt formats), tasks, weekly reports, defects, and images are preserved without triggering default password resets.

#### 2.5 First Login

Only when the `users` table is empty, DevHub provisions the `bootstrap_admin` account from `config.json` (default `admin`; initial password uses `DEVHUB_BOOTSTRAP_PASSWORD` when set, otherwise falls back to the username) with `must_change_password = 1`. The initial login requires setting a strong password (8–64 characters, no whitespace, containing letters, digits, and special characters), after which all sessions are revoked for re-authentication.

---

### 3. Docker Deployment & Usage

The repository includes a multi-stage `Dockerfile`, `docker-compose.yml`, container default config `docker/config.docker.json`, and initialization entrypoint `docker/entrypoint.sh`:

- Runs as non-root user `devhub` (UID `10001`), hardened in `docker-compose.yml` with `read_only: true`, `tmpfs: [/tmp]`, `cap_drop: [ALL]`, and `security_opt: [no-new-privileges:true]`.
- Persists all runtime state under `/data`: `/data/config.json`, `/data/project.db`, and `/data/certs/`.
- On first startup, automatically initializes `/data/config.json`, self-signed TLS certs, and an RSA-3072 login encryption key if absent, and reuses them across restarts.
- Includes a built-in HTTPS `HEALTHCHECK` against read-only `/healthz` (zero writes, never creates challenges) and clean `SIGTERM` graceful shutdown with SQLite WAL truncation.

#### 3.1 Docker Compose (Recommended)

```bash
docker compose up -d --build
```

Inspect status and logs:

```bash
docker compose ps
docker compose logs -f devhub
```

Access DevHub at:

- HTTPS: `https://<host-ip>:8443`
- HTTP redirect: `http://<host-ip>:8000` (redirects `302` to HTTPS)

#### 3.2 `docker build` & `docker run`

```bash
# Build image
docker build -t devhub:latest .

# Run with a named Docker volume
docker run -d \
  --name devhub \
  --restart unless-stopped \
  -p 8443:8443 \
  -p 8000:8000 \
  -e TZ=Asia/Shanghai \
  -v devhub_data:/data \
  devhub:latest
```

To bind-mount a host directory (for custom `config.json`, CA-signed TLS certs, or importing an existing `project.db`):

```bash
mkdir -p ./devhub-data/certs
sudo chown -R 10001:10001 ./devhub-data

docker run -d \
  --name devhub \
  --restart unless-stopped \
  -p 8443:8443 \
  -p 8000:8000 \
  -e TZ=Asia/Shanghai \
  -v "$(pwd)/devhub-data:/data" \
  devhub:latest
```

#### 3.3 Reverse Proxy Sub-Path Deployment

Set `base_url` in `config.json` to either a full public URL (`"https://example.com:9443/devhub"`) or a path prefix (`"/devhub"`). DevHub accepts both prefix-preserved and proxy-stripped paths, and redirects `/devhub` (without trailing slash) to `/devhub/` with HTTP `308`.

---

### 4. Windows Desktop Client (`devhub-client.exe`)

`windows-client/` is an isolated pure-Rust Windows desktop client crate (keeping the main server binary and Docker image untouched) supporting two modes:

1. **Team / Remote HTTPS Server Mode**: Connect to any intranet or remote DevHub HTTPS server (including reverse-proxy subpaths like `https://devhub.company.local/devhub`). On first connection, the client records and pins the server's **SHA-256 TLS certificate fingerprint (TOFU)**—removing red browser warnings for intranet self-signed certs while blocking unexpected certificate changes until explicitly approved.
2. **Managed Local Server Mode**: Place `devhub-client.exe` alongside `devhub.exe` (and static assets) to launch, health-probe, and cleanly stop a local DevHub instance directly from the client launcher without console popups.

Security & native desktop highlights:

- Binds strictly to an ephemeral `127.0.0.1` loopback port, enforces `Host` header validation against DNS-rebinding attacks, and guards all mutating `/__client/api/*` endpoints with a per-session random CSRF token (`X-DevHub-Client-Token`).
- Native Win32 system tray icon (double-click to open DevHub; right-click for settings, Windows startup toggle, or quit), single-instance mutex, and in-app `Ctrl+,` / `F9` shortcut to jump back to `/__client/`.
- CLI flags: `--server <URL>`, `--local`, `--local-port <PORT>`, `--launcher`, `--probe <URL>` (cross-platform JSON health & TLS SHA-256 fingerprint probe), and `--no-tray`.

#### 4.1 Build Locally on Windows

```powershell
# Build desktop client only -> dist\windows\devhub-client.exe
.\windows-client\build-windows.ps1

# Build portable bundle (devhub-client.exe + devhub.exe + static assets) -> dist\windows\
.\windows-client\build-windows.ps1 -BundleServer
```

#### 4.2 Automated Windows CI Builds

[`.github/workflows/windows-client.yml`](.github/workflows/windows-client.yml) runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and `cargo test` on `windows-latest` for both the server and desktop client, then uploads a ready-to-run `DevHub-Windows-x64.zip` artifact.

---

### 5. Configuration Reference (`config.json`)

| Key | Description |
| :--- | :--- |
| `host` | Bind address (`127.0.0.1` for local standalone; `0.0.0.0` for Docker/LAN) |
| `port` | HTTPS listen port (`1–65535`, default `8443`) |
| `base_url` | Optional public base URL or path prefix (e.g. `"/devhub"`); empty string for root deployment |
| `http_redirect_port` | Plaintext HTTP redirect port (default `8000`), or `null` to disable |
| `bootstrap_admin` | Initial admin provisioned only when `users` is empty (`username`: 3–40 `[A-Za-z0-9_]`, `name`: 1–50 chars) |
| `auth.token_ttl_seconds` | Bearer token TTL in seconds (default `7200`) |
| `tls.certfile` / `tls.keyfile` | Paths to PEM TLS certificate and private key (resolved relative to `config.json`) |
| `login_encryption.private_key_file` | Path to RSA (≥ 2048-bit PKCS#8 PEM) key for credential envelopes (separate from TLS key) |
| `login_encryption.challenge_ttl_seconds` | One-use challenge TTL (`1–600` seconds, default `120`) |

---

### 6. Development & Verification

```bash
# Server formatting, clippy lints, and full integration test suite (including WebCrypto & Python DB interop)
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test

# Windows desktop client formatting, clippy lints, and E2E tests
(cd windows-client && cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test)

# Build optimized standalone server binary
cargo build --release

# Frontend logic tests (including mobile layout & module tree interactions)
node test_frontend.cjs
```
