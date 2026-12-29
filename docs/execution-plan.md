# PortGate 多 Subagent 分波次实施方案（Execution Plan v0.1）

> [!NOTE]
> 本文档用于指导 `/compact` 之后的多 Subagent 协同实施，覆盖 **阶段一** 与 **阶段二** 全部研发、联调与验收闭环。所有子代理均以仓库内 [需求文档](./requirements.md)、[规格文档](./specification.md)、[概要设计](./high-level-design.md)、[详细设计](./detailed-design.md) 与 [接口协议规范](./api-and-protocol.md) 为唯一事实来源。

---

## 1. 已核实的本机工具链基线

在制定分波次计划前已实测确认本机全部工具链齐备（compact 后无需重复排查）：

| 工具链 | 实测版本 / 可用目标 | 对应阶段用途 |
| :--- | :--- | :--- |
| **Rust / Cargo** | `rustc 1.96.0` / `cargo 1.96.0` | 服务端、共享协议、传输层、客户端核心、Linux CLI、Windows 端与 FFI |
| **Rust 交叉编译目标** | `aarch64-apple-darwin`、`x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl`、`x86_64-unknown-linux-gnu`、`x86_64-pc-windows-gnu`、`x86_64-pc-windows-gnullvm` | 本机即可产出三端制品与 Linux 静态二进制 |
| **Xcode & macOS SDK** | `Xcode 27.3` / `macOS 27.3 SDK` / `Swift 6.4.4` | 阶段二 macOS 27 SwiftUI 原生客户端实机编译与验证 |
| **前端工具链** | `Node v26.4.0` / `pnpm 11.13.0` | 阶段一 React + TS + Tailwind + shadcn/ui 管理台开发与构建 |
| **容器环境** | `Docker 29.2.1` | Linux 静态客户端与服务端跨容器端到端验收 |

---

## 2. 总体编排拓扑（Wave DAG）

采用**“契约先行 → 互斥目录并行 → 波次门禁统一验收提交”**策略，将阶段一、二划分为 **7 个波次（Wave 0 – Wave 6）**，同一波次内各 Subagent 拥有完全不相交的文件目录所有权，彻底杜绝合并冲突与接口漂移。

```mermaid
flowchart TD
    W0["Wave 0（串行）：工程骨架与唯一契约层\nWorkspace + protocol + SQLite 迁移 + AGENTS.md"]

    W1A["Wave 1-A（并行）：隧道传输引擎\ntransport crate"]
    W1B["Wave 1-B（并行）：服务端领域与存储内核\nserver db/domain/services"]
    W1C["Wave 1-C（并行）：管理员 Web 控制台\nweb/ React+TS+Tailwind+shadcn"]

    W2A["Wave 2-A（并行）：服务端装配与 REST/SSE\nserver api/gateway/main"]
    W2B["Wave 2-B（并行）：客户端共享核心 + Linux CLI\nclient-core + client-cli"]

    W3["Wave 3（门禁）：阶段一全链路 E2E 联调验收\nCoordinator + Verifier Agent"]

    W4["Wave 4（串行）：跨语言 C-ABI 桥接层\nclient-ffi + 头文件 + 并发内存校验"]

    W5A["Wave 5-A（并行）：macOS 27 SwiftUI 原生端\napps/macos"]
    W5B["Wave 5-B（并行）：Windows 轻量原生 UI 端\napps/windows"]
    W5C["Wave 5-C（并行）：三端制品构建与分发流水线\npackaging/"]

    W6["Wave 6（门禁）：阶段二跨平台整合验收与收尾\nCoordinator + Verifier Agent"]

    W0 --> W1A
    W0 --> W1B
    W0 --> W1C
    W1A --> W2A
    W1B --> W2A
    W1A --> W2B
    W2A --> W3
    W2B --> W3
    W1C --> W3
    W3 --> W4
    W4 --> W5A
    W4 --> W5B
    W3 --> W5C
    W5A --> W6
    W5B --> W6
    W5C --> W6
```

---

## 3. 分波次 Subagent 任务与目录所有权矩阵

### 阶段一：纯 Rust 服务端 + Web 管理台 + Linux 客户端闭环

#### Wave 0：工程骨架与唯一契约层（1 个 Subagent，串行）
- **角色**：`Foundation Architect`
- **独占写目录**：仓库根目录配置、仓库 `AGENTS.md`（提交与测试规范）、`migrations/`、`crates/protocol/`，以及其余全部 Rust crate 的最小占位入口（使后续并行波次无需再修改根 Workspace 成员列表）。
- **核心交付**：
  1. 完整 Cargo Workspace 骨架与统一依赖版本锁定；
  2. `portgate-protocol`：14 组全局枚举、29 个统一错误码、10 字节帧头 + CBOR 14 类控制消息、TCP 首帧/回执码、8 字节 UDP 数据报帧、引导配置与权威快照结构，配齐编解码与非法帧边界单测；
  3. 全部 10 张 SQLite 表的版本化迁移脚本（含部分唯一索引与外键约束）及迁移验证单测。
- **门禁条件**：全 Workspace 校验通过，协议与迁移单测全绿后提交 Wave 0 里程碑，再启动 Wave 1。

#### Wave 1：核心引擎与前端并行构建（3 个 Subagent 并发）
| Subagent 角色 | 独占写目录 | 核心交付范围 | 独立验收门禁 |
| :--- | :--- | :--- | :--- |
| **1A · Transport Engineer** | `crates/transport/` | TLS 1.3 ALPN 分流抽象、Yamux 多路复用（0 号控制流高优先级与窗口流控）、QUIC 接入与 1.5s 自动降级、TCP 双向流转发（令牌桶限速 + 原子流量计数）、UDP 8 字节紧凑帧收发与有界 2048 项 LRU/TTL NAT 流表。 | `transport` 全部单测与集成测试通过（含大流量下控制流心跳不超时、UDP 泛洪上限回收）。 |
| **1B · Server Core Engineer** | `crates/server/src/db/`、`crates/server/src/domain/`、`crates/server/src/services/` | SQLite WAL 数据访问层与 6 大原子事务边界、标识/多会话/增量差异比对与自动/审批双裁决引擎、先试绑套接字再写租约的无竞态端口池与冷却回收器、三级无锁 CIDR 白名单引擎、无锁离线 GeoIP 解析器（内嵌国家库 + 城市库热替）、异步批量审计落盘器、内存级无损签名 ZIP 动态打包器。 | `server` 核心库全部单测通过（覆盖双审批矩阵、同标识多会话与断网恢复、端口粘性与冷却、白名单三级优先级、秒级到期熔断）。 |
| **1C · Web Frontend Engineer** | `web/` | 基于 React + TypeScript + Tailwind CSS + shadcn/ui 完整实现管理台：初始化/登录页、总览与离线矢量地理拓扑地图（含同城坐标聚合、LAN 分组、点击下钻抽屉）、审批中心（差异高亮）、标识管理与下载/轮换、会话与映射三级管理及白名单、端口池租约视图、审计日志、系统设置（GeoIP 与制品上传）；对齐协议文档的 API 客户端与 SSE 全局实时融合器。 | 类型检查、代码规范检查、前端单元测试与生产静态构建全通过。 |

#### Wave 2：服务端装配与客户端核心/Linux CLI 并行（2 个 Subagent 并发）
| Subagent 角色 | 独占写目录 | 核心交付范围 | 独立验收门禁 |
| :--- | :--- | :--- | :--- |
| **2A · Server Assembly & API Engineer** | `crates/server/src/api/`、`crates/server/src/gateway/`、`crates/server/src/main.rs`、`crates/server/tests/` | 装配单二进制服务端：挂载 TLS 443 ALPN 分流器与可选 QUIC 接入器、接入全部领域引擎与秒级熔断任务、实现 `/api/v1` 八大域 30+ 端点（含 CSRF 防护与登录失败锁定）、实现 6 类 SSE 实时事件流、内嵌 `web/` 生产静态产物、实现重启 60 秒宽限清洗与优雅停机。 | 服务端完整集成测试全通过（真实本地 TLS ALPN 双协议分流、全量 API 契约、SSE 推送、优雅停机）。 |
| **2B · Client Core & Linux CLI Engineer** | `crates/client-core/`、`crates/client-cli/` | 实现共享纯 Rust 客户端核心（同级引导配置自动导入、`instance_id` 持久化、QUIC 自动回落 TLS、指数退避重连与会话恢复、权威状态快照推送、内网目标合法性校验、本地 TCP/UDP 连通性预检、环形日志导出）；实现 Linux CLI（`config.toml` 解析、`run`/`status`/`reload`/`renew`/`probe`/`export-logs`/`service` 全子命令及 `0600` 权限本地 Unix 域套接字 IPC）。 | `client-core` 与 `client-cli` 全部单测及本地 IPC 测试通过。 |

#### Wave 3：阶段一端到端验收门禁（Verifier Subagent + Coordinator）
- **职责**：不修改架构设计，专门负责真跑全链路端到端验证并出具缺陷清单（如有问题定点回派对应责任 Agent 修复）：
  1. 启动单二进制 `portgate-server`，验证浏览器初始化管理员、创建“自动通过”与“需要审批”两类标识、下载 Linux 带标识 ZIP 包；
  2. 验证同一标识双实例并行上线互不顶号、单实例断网重连保原端口与倒计时；
  3. 验证真实 TCP 与 UDP 流量穿透转发、运行中 `reload` 增量变更不断开既有连接、`renew` 续期与审批流、到期后秒级强断与端口冷却隔离；
  4. 验证三级来源 IP 白名单拦截、轮换凭证踢断旧连接、离线地图节点定位与 SSE 实时刷新。
- **阶段一里程碑出口**：全套测试全绿、完成阶段一版本提交并推送 GitHub，方可进入阶段二。

---

### 阶段二：C-ABI 桥接 + macOS 27 SwiftUI 原生端 + Windows 轻量原生端

#### Wave 4：跨语言 FFI 桥接层（1 个 Subagent，串行）
- **角色**：`FFI Bridge Engineer`
- **独占写目录**：`crates/client-ffi/`
- **核心交付**：
  1. 按接口协议文档实现全部 11 个标准 C-ABI 导出接口与自动生成 C 头文件；
  2. 实现异步回调线程隔离与严格堆字符串生命周期管理；
  3. 验证 macOS `aarch64-apple-darwin` 静态库产物构建，并通过多线程并发调用与内存安全测试。
- **门禁条件**：FFI 并发测试与静态库构建通过后提交，解锁 Wave 5 并行开发。

#### Wave 5：双桌面原生端与三端打包流水线并行（3 个 Subagent 并发）
| Subagent 角色 | 独占写目录 | 核心交付范围 | 独立验收门禁 |
| :--- | :--- | :--- | :--- |
| **5A · macOS 27 SwiftUI Engineer** | `apps/macos/` | 基于 Xcode 27.3 + macOS 27.3 SDK 构建纯原生 SwiftUI 应用（主窗口四段布局 + `MenuBarExtra` 菜单栏常驻 + 临近 15 分钟本地通知 + 拖放/同级引导配置自动导入应用支持目录 + 退出优雅断开），静态链接 `client-ffi`。 | `xcodebuild -sdk macosx27.3` 编译通过、Swift 桥接单测通过、本机真机启动与连接验证通过。 |
| **5B · Windows Native UI Engineer** | `apps/windows/` | 采用纯 Rust 轻量原生框架（Slint 静态编译）直接内嵌 `client-core`，实现与 macOS 对齐的四段主窗口、系统托盘驻留（关窗最小化防误断）、引导配置导入 `%LOCALAPPDATA%\PortGate\` 与普通用户权限运行；交叉编译产出独立单文件 `.exe`。 | UI 状态绑定测试通过，本机成功交叉编译出独立 `x86_64` `.exe` 且体积轻巧无重型依赖。 |
| **5C · Packaging & Delivery Engineer** | `packaging/` | 编写三端自动化交叉编译、SHA-256 校验清单生成、服务端制品注册与动态 ZIP 交付包端到端校验脚本（覆盖 Linux `amd64/arm64` musl、macOS `arm64`、Windows `x86_64`）。 | 全平台构建产物清单生成无误，服务端上传制品并动态打包出的三端 ZIP 完整性与签名保护校验通过。 |

#### Wave 6：阶段二跨平台整合验收（Verifier Subagent + Coordinator）
- **职责**：执行全仓回归测试 + 跨平台真机联调（macOS 27 原生客户端 + Linux 容器客户端同时挂在同一标识下接入本机/测试服务端，校验地图双节点展示、多会话并行、审批、续期、白名单、强断及 Windows 交付包完整性校验），完成后打阶段二里程碑提交并推送 GitHub。

---

## 4. Subagent 协同治理与防漂移守则

1. **严格目录所有权隔离**：同一波次内任何 Subagent 只能修改自己获授权的目录；若发现共享契约（`crates/protocol`、`migrations/`、根目录配置）确需微调，必须暂停并上报主协调者（Coordinator）统一裁决与同步更新 `docs/api-and-protocol.md`，严禁私自改契约。
2. **契约先行与测试红线**：每个 Subagent 派发时固定要求先阅读对应设计章节；交付物必须附带完整单元/集成测试，严禁为让检查通过而删减、跳过测试或放宽断言。
3. **固定回报格式**：每个 Subagent 结束时只汇报四项内容——完成清单、新增与执行的验证命令及通过结果、遗留边界或风险提示、是否需要更新共享契约，减少主协调者上下文膨胀。
4. **波次级统一提交**：由主协调者在每个波次全部验收绿灯后统一执行 Git 提交与推送，确保主分支每个提交都可编译、可测试、可回滚。

---

## 5. `/compact` 后的执行衔接建议

- **路径建议（两种方式任选其一）**：
  - **方式 1（直接在当前对话继续）**：执行 `/compact` 压缩当前对话上下文后，直接指令“按 `docs/execution-plan.md` 启动 Wave 0（或阶段一）”，主协调者将自动在 `/Users/johnny/Code/J/Projects/portgate` 按波次派发 Subagent。
  - **方式 2（更推荐，零跨仓库路径摩擦）**：新开一个以 `/Users/johnny/Code/J/Projects/portgate` 为工作目录的会话，直接指令“阅读 `docs/execution-plan.md` 与 `docs/` 下设计文档，按方案启动 Wave 0”，所有命令和沙箱路径将原生对齐新仓库，无需任何跨目录提权。
- **保留参考环境提示**：当前本机仍在运行 `frp-panel-master`（`http://127.0.0.1:9881`），在 Wave 1C 实现离线地图和界面风格时可直接作为可视化参照；不需要时随时移除容器即可。
