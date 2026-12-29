# PortGate Repository Governance (`AGENTS.md`)

本文档定义 PortGate 仓库的工程治理基线，适用于所有人工贡献者、Coordinator 与多波次 Subagent。

---

## 1. 唯一事实来源与契约冻结

所有实现均以下列设计文档为唯一事实来源：

- `docs/requirements.md`（PRD）
- `docs/specification.md`（Specification）
- `docs/high-level-design.md`（HLD）
- `docs/detailed-design.md`（LLD）
- `docs/api-and-protocol.md`（Protocol & API Spec）
- `docs/execution-plan.md`（多 Subagent 分波次实施方案）

Wave 0 完成后，共享契约层即进入冻结状态：
- 冻结范围：`crates/protocol/`、`migrations/`、根 `Cargo.toml`、`docs/api-and-protocol.md`。
- 后续任何波次如发现共享契约确实需要调整，**严禁私自修改**，必须暂停并上报 Coordinator 统一裁决、同步更新文档与契约后再继续。

---

## 2. 提交规范（Conventional Commits）

所有 Git 提交信息必须遵循 **Conventional Commits** 规范：

```text
<type>(<optional-scope>): <concise imperative summary>
```

- 常用 `type`：`feat`、`fix`、`refactor`、`perf`、`test`、`docs`、`build`、`ci`、`chore`。
- 常用 `scope`：`workspace`、`protocol`、`transport`、`server`、`web`、`client-core`、`client-cli`、`client-ffi`、`macos`、`windows`、`packaging`。
- 每次提交只包含当前任务/波次相关改动，不得混入无关修改或临时调试产物。
- 多 Subagent 波次执行期间，由 Coordinator 统一完成验收门禁后执行提交；未经明确授权，Subagent 不直接执行 `git commit`。

---

## 3. 版本号提升与 `HISTORY.md` 规范

### 3.1 版本号单一事实来源
- Rust Workspace 根 `Cargo.toml` 的 `[workspace.package].version` 是项目主版本号的唯一事实来源；所有 workspace crate 必须继承 `version.workspace = true`。
- 跨端产物在引入后须同步版本号：
  - `web/package.json`（Wave 1C 引入）
  - `apps/macos`（Wave 5A 引入）
  - `apps/windows/Cargo.toml`（Wave 5B 引入）
- 遵循语义化版本（SemVer：`MAJOR.MINOR.PATCH`）：
  - `0.x.0`：阶段或波次里程碑功能交付；
  - `0.x.y`：缺陷修复、安全加固或回归修补；
  - `1.0.0+`：正式发布后的不兼容/兼容/修复版本。

### 3.2 `HISTORY.md` 更新要求
- 每次版本号提升或波次里程碑提交时，**必须同步更新根目录 `HISTORY.md`**。
- 记录按时间倒序排列，包含版本号、日期与分类摘要（`Added` / `Changed` / `Fixed` / `Security`），清晰反映面向用户与运维的实际变化。

---

## 4. 测试完整性红线

- **严禁删减或弱化测试**：禁止为了回避完善实现或强行让检查通过，而删除、跳过（如随意加 `#[ignore]`）、注释现有单元测试或集成测试，亦不得通过放宽断言、裁剪边界场景或降低校验标准来规避失败。
- **仅允许在业务逻辑真实变更时调整测试**：调整后须保持同等或更严格的验证深度，并在提交说明或汇报中写明调整依据。
- **门禁要求**：代码合入前须确保 `cargo check --workspace --all-targets` 无 warning/错误，且对应波次全部单元、集成及边界测试全绿。

---

## 5. 技术与安全红线

- **纯 Rust 加密后端**：TLS / QUIC 统一使用纯 Rust `ring` 后端（`rustls` / `tokio-rustls` / `quinn` / `rcgen` 均禁用默认 `aws-lc-rs`），避免引入 OpenSSL 或 C/NASM 交叉编译障碍，保障 Linux musl 与 Windows gnu 交叉编译顺畅。
- **敏感信息零明文落盘与脱敏日志**：标识密钥与管理员密码在服务端仅存单向哈希；日志与审计严禁打印明文密码、设备凭证或业务转发载荷。
- **签名客户端零篡改**：动态生成带标识客户端 ZIP 时，严禁修改预签名可执行文件或 `.app` 本体，只通过同级 `portgate-bootstrap.json` 注入身份与服务器配置。
- **客户端零反向控制**：隧道协议严禁包含远程命令执行、Shell 或任意未申报内网端口探测能力。

---

## 6. Wave 目录所有权隔离与 Worktree 并行规范

- 严格按照 `docs/execution-plan.md` 第 3 节的目录所有权矩阵划定写权限，同一波次并行开发的 Subagent 目录严格互斥：
  - Wave 0：根目录治理配置、`Cargo.toml`、`Cargo.lock`、`migrations/`、`crates/protocol/` 与各 crate 初始骨架。
  - Wave 1A：`crates/transport/`
  - Wave 1B：`crates/server/src/db/`、`crates/server/src/domain/`、`crates/server/src/services/`
  - Wave 1C：`web/`
  - Wave 2A：`crates/server/src/api/`、`crates/server/src/gateway/`、`crates/server/src/main.rs`、`crates/server/tests/`
  - Wave 2B：`crates/client-core/`、`crates/client-cli/`
  - Wave 4：`crates/client-ffi/`
  - Wave 5A：`apps/macos/`
  - Wave 5B：`apps/windows/`
  - Wave 5C：`packaging/`
- 并行波次使用 Git worktree 隔离工作区，统一放置于仓库根目录 `.worktrees/<wave-id>/`（已被 `.gitignore` 忽略），依赖版本由提交入库的 `Cargo.lock` 锁定以保证多 worktree 可复现构建。
- 每个 Subagent 完成交付时按固定四项格式汇报：完成清单、执行的验证命令及通过结果、遗留边界或风险提示、是否需要更新共享契约。
