# PortGate Packaging, Cross-Compilation & Release Delivery

本目录承载 PortGate 三端客户端（Linux `amd64/arm64`、macOS `arm64/universal`、Windows `x86_64`）与管理端 Web 静态资源的自动化构建、代码签名/公证、SHA-256 校验清单生成、服务端制品自动注册，以及动态带标识 ZIP 零篡改端到端验收流水线。

---

## 目录结构

```text
packaging/
├── .gitignore                  # 忽略 dist/ 构建产物与临时目录
├── README.md                   # 本文档
├── macos/
│   └── entitlements.plist      # macOS Hardened Runtime 签名权限清单
└── scripts/
    ├── common.sh               # 公共日志、版本号解析、SHA-256、工具链探测函数库
    ├── build-web.sh            # 构建管理端 web/dist 生产静态资源
    ├── build-linux.sh          # 交叉编译静态 Linux musl 客户端（amd64/arm64）及可选服务端
    ├── build-macos.sh          # 构建 client-ffi 静态库 + macOS PortGate.app 签名/公证/归档
    ├── build-windows.sh        # 交叉编译 Windows x86_64 单文件 .exe + 可选 Authenticode 签名
    ├── build-all.sh            # 一键编排全平台构建并自动生成与校验发布清单
    ├── generate-manifest.sh    # 生成 SHA256SUMS.txt 与 manifest.json，支持独立验签模式
    ├── register-artifacts.sh   # 自动登录 portgate-server 批量上传并逐位校验预签名制品
    ├── deploy-server.sh        # 通过 SSH 原子替换远程 systemd 服务端，含探活与失败自动回滚
    └── verify-delivery.sh      # 端到端交付验收套件（零篡改 ZIP、macOS 验签、Docker 静态运行、一次性脚本）
```

---

## 构建依赖与工具链基线

| 目标平台 | 所需工具链 | 产出制品命名 |
| :--- | :--- | :--- |
| **Web 管理端** | Node.js + `pnpm`（或 `npm`） | `web/dist/`（内嵌于 `portgate-server` 单二进制） |
| **Linux 静态客户端** | `rustc` + `x86_64-unknown-linux-musl` & `aarch64-unknown-linux-musl` + Homebrew LLVM (`clang`/`llvm-ar`) + `rust-lld`（或 `musl-gcc` / Docker） | `portgate-<version>-linux-amd64`<br>`portgate-<version>-linux-arm64` |
| **Linux 静态服务端（可选）** | `musl-gcc` 或 Docker（`rusqlite` 内嵌 `sqlite3.c` 需完整 musl 头文件） | `portgate-server-<version>-linux-amd64`<br>`portgate-server-<version>-linux-arm64` |
| **macOS 原生客户端** | macOS 宿主机 + Xcode（支持 `macosx27.3` SDK）+ `aarch64-apple-darwin`（`universal` 需额外装 `x86_64-apple-darwin`）+ `codesign` / `ditto` / `xcrun` | `PortGate-<version>-macos-arm64.app.zip`（或 `universal`） |
| **Windows 轻量客户端** | `rustc` + `x86_64-pc-windows-gnullvm`（或 `x86_64-pc-windows-gnu` / `msvc`）+ LLVM `clang`/`rust-lld`（或 `mingw-w64`） | `portgate-<version>-windows-amd64.exe` |
| **清单/注册/验收脚本** | `bash` (3.2+), `python3`, `curl`, `file`, `zip`/`unzip`, `shasum`/`sha256sum`，可选 `docker` | `SHA256SUMS.txt`、`manifest.json` |

> **纯 Rust 加密与无头文件 musl 交叉编译说明**：`portgate` CLI 统一使用 `ring` 纯 Rust/汇编加密后端且不依赖 OpenSSL 或 SQLite。在 macOS 上，`build-linux.sh` 自动通过 Homebrew LLVM `clang`（配合 `--target=<triple> -ffreestanding -DRING_CORE_NOSTDLIBINC=1`）+ `rust-lld` + Rust 自带 self-contained `libc.a` 原生编译出 100% 静态链接的 Linux `amd64`/`arm64` ELF 二进制，无需启动容器即可在数十秒内完成构建；同时保留 `--backend docker` 回退支持。

---

## 代码签名与公证环境变量

### macOS 开发者签名与 Apple 公证（`build-macos.sh`）

| 环境变量 | 说明 |
| :--- | :--- |
| `CODESIGN_IDENTITY` | Apple `Developer ID Application: ...` 证书名称；留空时执行标准 ad-hoc 签名（`codesign --force --deep --sign -`）并通过 `codesign --verify --deep --strict` 校验。 |
| `NOTARY_PROFILE` | 通过 `xcrun notarytool store-credentials` 预存的 Keychain 配置名；仅在同时设置 `CODESIGN_IDENTITY` 时触发公证提交、票据装订（`stapler staple`）与重新归档。 |
| `MACOS_ENTITLEMENTS` | 自定义权限清单路径，默认使用 `packaging/macos/entitlements.plist`。 |
| `MACOS_SDK` | 显式覆盖 Xcode SDK 名称；默认自动优先选用 `macosx27.3`，未安装时回退至 `macosx`。 |

### Windows Authenticode 代码签名（`build-windows.sh`）

| 环境变量 | 说明 |
| :--- | :--- |
| `WINDOWS_SIGN_HOOK` | 自定义可执行签名钩子脚本路径，构建脚本将以 `<hook> <path-to-exe>` 调用（适合 KMS / HSM / Azure Trusted Signing 流水线）。 |
| `WINDOWS_SIGN_CERT` | PKCS#12 (`.pfx`/`.p12`) 证书文件路径，自动调用 `osslsigncode` 或 `signtool` 执行 SHA-256 签名与时间戳。 |
| `WINDOWS_SIGN_PASSWORD` | 配合 `WINDOWS_SIGN_CERT` 使用的证书密码。 |
| `WINDOWS_TIMESTAMP_URL` | RFC 3161 时间戳服务器地址，默认 `http://timestamp.digicert.com`。 |

---

## 一键构建、清单校验与服务端注册流程

### 1. 全平台一键构建与清单生成

```bash
# 编排构建全部已检出目标（自动跳过尚未合入或非目标宿主机平台），并自动生成与校验 manifest.json
./packaging/scripts/build-all.sh

# 仅构建 Linux 双架构静态客户端（产出到 packaging/dist/<version>/）
./packaging/scripts/build-linux.sh --target all

# 同时构建 Linux 静态客户端与静态服务端（通过 Docker 后端）
./packaging/scripts/build-linux.sh --target all --with-server --backend docker

# 单独构建 macOS（带 Developer ID 签名与公证）
CODESIGN_IDENTITY="Developer ID Application: Example Corp (TEAMID)" \
NOTARY_PROFILE="portgate-notary" \
  ./packaging/scripts/build-macos.sh --arch arm64

# 单独构建 Windows x86_64 单文件客户端
./packaging/scripts/build-windows.sh
```

所有构建产物默认输出至 `packaging/dist/<version>/`（已在 `packaging/.gitignore` 忽略，不污染 Git 工作区）。

### 2. 独立生成与验签校验清单

```bash
# 扫描产物目录，生成 SHA256SUMS.txt 与结构化 manifest.json
./packaging/scripts/generate-manifest.sh --dir packaging/dist/0.5.0

# 独立完整性校验（校验所有文件大小、SHA-256 及两个清单间一致性；篡改任意 1 字节即非零退出）
./packaging/scripts/generate-manifest.sh --verify --dir packaging/dist/0.5.0
```

### 3. 向运行中的 `portgate-server` 自动注册预签名制品

```bash
# 自动通过管理员会话 Cookie + X-CSRF-Token + X-Requested-With 登录并逐一上传全部客户端制品
PORTGATE_ADMIN_PASSWORD='YourStrongAdminPassword' \
  ./packaging/scripts/register-artifacts.sh \
    --server-url https://portgate.example.com \
    --username admin \
    --manifest packaging/dist/0.5.0/manifest.json
```

本地自签测试服务端可追加 `--insecure`（或 `--cacert <cert.pem>`）。脚本在每次上传后逐位比对服务端返回的 `sha256`、`file_size`、`version` 与 `is_active`，并在全部上传完成后复核 `GET /api/v1/system/artifacts`。

---

## 端到端交付与签名保护验收

```bash
# 运行完整端到端验收套件
./packaging/scripts/verify-delivery.sh

# 强制要求执行 Docker 真 Linux 容器冒烟测试（无 Docker 时报错而非跳过）
./packaging/scripts/verify-delivery.sh --require-docker
```

`verify-delivery.sh` 会自动拉起一个完全隔离的临时 `portgate-server`（使用临时目录和随机端口，退出时自动清理），按序验证：

1. **清单防篡改**：生成 `manifest.json` 与 `SHA256SUMS.txt` 并执行 1 字节翻转负向测试，确认校验失败退出；
2. **管理员初始化与制品注册**：初始化管理员，并调用 `register-artifacts.sh` 注册 Linux `amd64/arm64`（真实静态二进制）、macOS `.app.zip` 与 Windows `.exe`（若对应桌面端尚未合入则自动生成带真实 `codesign` 签名的测试 `.app.zip` 与 PE32+ stub 并显式标注）；
3. **动态带标识 ZIP 完整性与零篡改保护**：创建测试标识并依次下载全部平台交付包，逐一校验：
   - 响应头 `X-Package-SHA256` 与实际下载 ZIP 哈希完全一致；
   - ZIP 根层 `portgate-bootstrap.json` 含合法 `schema_version=1`、`identity_id`、`identity_name`、`identity_secret`、`server_host`、`server_port` 与 `server_cert_sha256`；
   - ZIP 内预签名客户端本体（Linux 二进制 / Windows `.exe` / macOS `.app` 内所有文件及符号链接）与上传原制品逐字节 SHA-256 100% 一致，且 macOS `.app` 在解包后仍严格通过 `codesign --verify --deep --strict`；
4. **Docker 真 Linux 静态容器冒烟测试**：将从交付 ZIP 解压出的本机匹配架构 Linux 静态 `portgate` 二进制挂载进纯净容器（`alpine`/`busybox` 或零依赖 `scratch` 镜像），实测运行 `portgate --help` 与 `portgate probe`；
5. **Linux 一次性引导脚本**：调用 `POST /api/v1/identities/:id/linux-bootstrap` 获取一次性令牌地址，校验首次 `GET` 返回 `200`、脚本通过 `sh -n` 语法校验且含 `chmod 600` 与制品 SHA-256，二次 `GET` 返回 `410 TOKEN_INVALID_OR_EXPIRED`。

### 跨平台同标识并发与治理闭环验收（Milestone M8）

```bash
# 需先通过 build-all.sh 构建出真实三端制品
./packaging/scripts/verify-cross-platform.sh
```

该脚本在真实单二进制 `portgate-server` 上完成：三端真实制品上传与动态交付包下载、Windows PE32+ x86-64 交付包逐字节与引导配置校验、**macOS 27 原生 `PortGate.app`（只读目录自动导入）与 Linux `FROM scratch` 静态容器客户端在同一标识下并行在线**（校验 `/api/v1/overview` 多节点地图与实时 TCP/UDP 转发），以及 `manual` 标识的新会话审批、IPC 续期审批、三级来源 IP 白名单与管理员强断 + 端口冷却全链路验证。

---

## GitHub Actions CI/CD 流水线

- **CI（`.github/workflows/ci.yml`）**：在推送 `main` 或发起 PR 时自动执行 Web 前端检查与单测、Rust Workspace 编译与测试、Windows 客户端测试、macOS FFI + SwiftUI XCTest 以及打包脚本语法校验。
- **Release & Deploy（`.github/workflows/release-deploy.yml`）**：在推送版本标签（`v*`）或手动触发（`workflow_dispatch`）时，并行构建静态 Linux `x86_64` 服务端（内嵌前端）、macOS Apple Silicon（`arm64`）与 Windows `amd64` 客户端，校验并发布 GitHub Release，随后调用 `deploy-server.sh` 原子部署服务端（失败自动回滚）并通过 `register-artifacts.sh` 自动上传激活两端客户端制品。
- **所需 GitHub Secrets**：
  - 服务端部署：`DEPLOY_HOST`、`DEPLOY_PORT`、`DEPLOY_USER`、`DEPLOY_SSH_KEY`、`DEPLOY_KNOWN_HOSTS`
  - 客户端制品自动注册：`PORTGATE_SERVER_URL`、`PORTGATE_ADMIN_USER`、`PORTGATE_ADMIN_PASSWORD`、`PORTGATE_SERVER_INSECURE`
  - 可选正式代码签名：macOS（`MACOS_CODESIGN_P12_BASE64`、`MACOS_CODESIGN_P12_PASSWORD`、`MACOS_CODESIGN_IDENTITY`、`MACOS_APPLE_ID`、`MACOS_TEAM_ID`、`MACOS_APP_SPECIFIC_PASSWORD`）；Windows（`WINDOWS_SIGN_CERT_BASE64`、`WINDOWS_SIGN_PASSWORD`、`WINDOWS_TIMESTAMP_URL`）
