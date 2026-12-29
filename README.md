# PortGate

专注 **TCP / UDP Socket 映射** 的纯 Rust 受控内网穿透平台与多端轻量客户端。

## 项目定位

- **单公网服务器部署**：纯 Rust 一体化服务端同时承载管理后台、控制面、审批调度、端口池管理、离线地理拓扑地图与加密数据转发网关。
- **管理员强管控**：在基于 React + TypeScript + Tailwind CSS + shadcn/ui 的管理平台中创建标识（内置“自动通过 / 需要审批”策略）、下载携带标识的客户端包，并对标识、并行会话、单条映射与来源白名单进行全生命周期管控。
- **多端原生轻量体验**：三端客户端共享同一套 Rust 核心引擎，分别提供 Linux 配置与命令行工具、Windows 轻量原生 UI、macOS 27 SDK 原生 SwiftUI 客户端，支持多组 Socket 申报、增量热更新、自动回显公网端口与会话统一倒计时续期。

## 文档索引

- [需求文档（PRD）](./docs/requirements.md) — 业务目标、四层模型、审批与有效期规则、管理端与三端客户端功能范围（阶段一、二）。
- [技术规格文档（Specification）](./docs/specification.md) — 总体架构、目录规划、数据模型、通信与转发协议、状态机、平台 API、FFI 契约、安全防护与验收标准。
- [概要设计文档（HLD）](./docs/high-level-design.md) — 子系统拆分、进程并发模型、控制/数据面转发管线、客户端共享核心与三端原生集成、前端分层、部署拓扑与风险规避。
- [详细设计文档（LLD）](./docs/detailed-design.md) — 10 张 SQLite 完整表结构与事务边界、二进制控制帧与 TCP/UDP 数据帧规格、增量审批与端口池算法、管理端 API 矩阵、C-ABI 接口与三端实现细则。
- [接口与协议规范文档（Protocol & API Spec）](./docs/api-and-protocol.md) — 跨端唯一接口契约：全局枚举与错误码字典、二进制控制/数据帧逐字段规范、管理端全部 REST API 与 SSE 载荷、Linux 本地 IPC 及跨语言 C-ABI 状态快照契约。
- [多 Subagent 实施方案（Execution Plan）](./docs/execution-plan.md) — 基于本机实测工具链的 7 波次并行分工 DAG、目录所有权隔离矩阵、阶段门禁与 `/compact` 后启动指南。
