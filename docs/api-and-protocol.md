# PortGate 接口与协议规范文档（Protocol & API Spec v0.1）

> [!NOTE]
> 本文档是 **PortGate** 跨端协作的唯一接口契约基准，覆盖四类边界协议：**客户端↔服务端二进制隧道协议**、**管理前端↔服务端 HTTP REST & SSE 接口**、**Linux CLI↔守护进程本地 IPC 协议**，以及 **原生桌面端↔Rust 核心 C-ABI 接口与状态快照协议**，适用于阶段一与阶段二全部开发与联调。

---

## 1. 全局枚举字典与通用约定

### 1.1 全局枚举值总表
为避免服务端、Web 前端、Rust 核心、SwiftUI 与 Windows UI 出现字段值不一致，所有枚举统一使用小写下划线字符串（二进制协议内对应固定整型编码）：

| 枚举类别 | 标准取值与语义 |
| :--- | :--- |
| **审批模式（approval_mode）** | `auto`（自动通过）、`manual`（需要审批） |
| **映射协议（protocol）** | `tcp`、`udp` |
| **标识允许协议（allowed_protocols）** | `tcp`、`udp`、`both` |
| **标识状态（identity_status）** | `enabled`（启用）、`disabled`（禁用） |
| **会话状态（session_status）** | `pending_approval`（待首次审批）、`active`（运行中）、`pending_renewal`（待续期审批）、`reconnecting`（断线等待重连）、`expired`（已到期）、`rejected`（已拒绝）、`force_closed`（管理员强断）、`closed`（优雅关闭） |
| **映射状态（mapping_status）** | `pending_approval`（待审批）、`listening`（公网监听中）、`paused_by_admin`（管理员停用）、`rejected`（审批拒绝）、`released`（已释放回收） |
| **目标健康态（target_health）** | `unknown`（未探测）、`ok`（可达）、`unreachable`（不可达） |
| **工单类型（approval_type）** | `new_session`（新建会话）、`mapping_delta`（映射增量变更）、`session_renew`（会话续期） |
| **工单状态（approval_status）** | `pending`（待处理）、`approved`（已批准）、`rejected`（已拒绝）、`cancelled`（已取消） |
| **端口租约态（lease_status）** | `allocated`（已分配）、`cooling`（冷却隔离中） |
| **白名单作用域（scope_type）** | `global`（全局）、`session`（单会话）、`mapping`（单映射） |
| **地理来源（geo_source）** | `geoip`（离线 GeoIP 库定位）、`lan`（内网/私有地址）、`unknown`（无法定位） |
| **会话终止码（terminate_reason）** | `expired`（到期熔断）、`admin_force_close`（管理员强断）、`identity_disabled`（标识禁用）、`secret_rotated`（凭证轮换）、`server_shutdown`（服务端维护重启）、`client_closed`（客户端主动关闭） |
| **平台与架构（platform / arch）** | 平台：`linux`、`macos`、`windows`；架构：`amd64`、`arm64`、`universal`（仅 macOS 交付包） |

### 1.2 通用类型与校验规则
- **时间戳**：所有时间戳字段均以 `_ms` 结尾，采用 64 位无符号整数表示 UTC 毫秒时间戳；时长字段均以 `_sec` 结尾，采用正整数秒。
- **端口范围**：TCP/UDP 端口均为 `1` 至 `65535` 的整数；目标 IP 仅接受合法 IPv4/IPv6 字面量（禁止域名以杜绝内网 DNS 劫持或 SSRF 歧义）。
- **字符串长度约束**：标识名 1–64 字符、分组标签 0–32 字符、备注与审批意见 0–255 字符、规则 ID 1–64 字符。

---

## 2. 客户端 ↔ 服务端隧道通信协议（`portgate-tunnel/1`）

### 2.1 传输建立与分流规范
1. **TCP 主干通道（强制必选）**：连接公网服务器 TCP `443` 端口，发起 TLS 1.3 握手并携带 ALPN `portgate-tunnel/1`。握手成功后升级为 Yamux 多路复用会话（客户端主动打开第一条双向控制子流，服务端按需打开业务数据子流）。
2. **QUIC 加速通道（默认启用、自动降级）**：客户端连接 UDP `443`（ALPN `portgate-tunnel/1`、关闭 0-RTT、启用 Datagram、保活 10 秒、空闲超时 30 秒）。若 1.5 秒内未完成握手，自动取消探测并回落至 TCP 443 TLS 主干。
3. **证书校验**：默认使用系统根证书验证公网域名证书；若引导配置提供了 `server_cert_sha256`，则按该证书公钥/整证书 SHA-256 指纹执行严格固定校验（支持无公网域名自签部署）。
4. **重连退避参数**：断线后在本地估算会话未过期前提下，按 1s → 2s → 4s → 8s → 15s → 30s（上限 30 秒，叠加 ±20% 随机抖动防止重连风暴）自动重试。

### 2.2 控制面二进制帧布局
控制子流承载全部控制消息，采用定长帧头 + CBOR 载荷，大端字节序：

| 字节偏移 | 长度 | 字段 | 说明 |
| :--- | :--- | :--- | :--- |
| `0` | 1 字节 | `version` | 协议版本号，当前固定为 `1`；收到不支持的版本立即回复协议错误并断开。 |
| `1` | 1 字节 | `msg_type` | 消息类型码（`0x01`–`0x0E`）。 |
| `2` | 4 字节 | `request_id` | 请求关联序号（请求与响应严格一致；服务端主动推送消息填 `0`）。 |
| `6` | 4 字节 | `payload_len` | 后续 CBOR 载荷字节数，硬上限 `1048576`（1 MiB）；超限直接强制断开连接防内存耗尽。 |
| `10` | `payload_len` | `payload` | CBOR 编码的键值对载荷（使用紧凑整数键，未知键按向后兼容原则忽略）。 |

### 2.3 控制消息逐字段契约（14 种消息）

#### 1. `0x01 HelloReq`（客户端 → 服务端，认证握手）
| 键序号 | 字段名 | 类型 | 必填 | 约束与语义 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `identity_id` | 字符串 | 是 | 标识 UUID |
| 2 | `secret` | 字符串 | 是 | 该标识专属设备凭证明文（全程在 TLS 1.3 通道内传输） |
| 3 | `instance_id` | 字符串 | 是 | 客户端本地持久化的唯一实例 UUID，用于多会话并行区分与断网恢复 |
| 4 | `session_remark` | 字符串 | 否 | 现场填写的本次会话备注（最长 128 字符） |
| 5 | `hostname` | 字符串 | 是 | 客户端机器主机名 |
| 6 | `platform` | 枚举字符串 | 是 | `linux` / `macos` / `windows` |
| 7 | `arch` | 枚举字符串 | 是 | `amd64` / `arm64` |
| 8 | `client_version` | 字符串 | 是 | 客户端语义化版本号 |

#### 2. `0x02 HelloResp`（服务端 → 客户端，认证结果）
| 键序号 | 字段名 | 类型 | 必填 | 约束与语义 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `accepted` | 布尔 | 是 | 是否准入成功 |
| 2 | `error_code` | 字符串 | 否 | 拒绝时必填（如凭证无效、标识禁用、超过最大并发会话数） |
| 3 | `error_msg` | 字符串 | 否 | 拒绝时的可读提示 |
| 4 | `session_id` | 字符串 | 条件 | `accepted=true` 时必填，会话 UUID |
| 5 | `resumed` | 布尔 | 条件 | 是否成功恢复既有未过期会话 |
| 6 | `approval_mode` | 枚举字符串 | 条件 | 当前标识审批策略（`auto` / `manual`） |
| 7 | `quota` | 对象 | 条件 | 包含：`max_mappings_per_session`、`allowed_protocols`、`max_single_duration_sec`、`max_total_duration_sec`、`bandwidth_limit_kbps` |
| 8 | `server_now_ms` | 无符号整数 | 是 | 服务端当前 UTC 毫秒时间戳 |
| 9 | `snapshot` | 状态快照对象 | 条件 | `resumed=true` 时直接附带最新 `StateSnapshot` |

#### 3. `0x03 SyncMappingsReq`（客户端 → 服务端，申报/增量更新映射）
| 键序号 | 字段名 | 类型 | 必填 | 约束与语义 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `session_remark` | 字符串 | 否 | 同步更新会话备注 |
| 2 | `requested_duration_sec` | 无符号整数 | 条件 | 首次激活会话时必填（正整数秒，受标识配额约束）；运行中增量变更可省略 |
| 3 | `mappings` | 对象数组 | 是 | 目标期望列表（空数组表示清空全部映射）；每项含：`local_rule_id`（必填）、`protocol`（`tcp`/`udp`）、`target_ip`（必填合法 IP）、`target_port`（1–65535）、`remark`（可选） |

#### 4. `0x04 SyncMappingsResp`（服务端 → 客户端）
| 键序号 | 字段名 | 类型 | 必填 | 约束与语义 |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `result` | 枚举字符串 | 是 | `applied`（已生效）/ `pending_approval`（全部或部分变更等待审批）/ `rejected`（输入或配额被拒） |
| 2 | `approval_id` | 字符串 | 否 | 进入待审批时返回关联工单 ID |
| 3 | `error_code` | 字符串 | 否 | 拒绝错误码 |
| 4 | `error_msg` | 字符串 | 否 | 拒绝可读提示 |
| 5 | `snapshot` | 状态快照对象 | 条件 | 除参数非法被拒外均返回最新权威 `StateSnapshot` |

#### 5. `0x05 RenewSessionReq` & `0x06 RenewSessionResp`（会话统一续期）
- **请求字段**：`1: extend_duration_sec`（正整数秒，必填）、`2: reason`（可选续期说明，0–255 字符）。
- **响应字段**：`1: result`（`approved` / `pending_approval` / `rejected`）、`2: approval_id`（待审批时返回）、`3: new_expires_at_ms`（已批准时返回）、`4: error_code` / `5: error_msg`、`6: snapshot`（权威状态快照）。

#### 6. `0x07 StateSnapshotPush`（服务端 → 客户端，权威状态推送）
任一审批裁决、端口变动、管理员干预、统计聚合或时长调整均推送同一权威对象 `StateSnapshot`：

| 键序号 | 字段名 | 类型 | 说明 |
| :--- | :--- | :--- | :--- |
| 1 | `server_now_ms` | 无符号整数 | 服务端当前 UTC 毫秒时间 |
| 2 | `session_id` | 字符串 | 会话 ID |
| 3 | `session_status` | 枚举字符串 | 当前会话状态 |
| 4 | `expires_at_ms` | 无符号整数（可空） | 统一到期时间戳（待首次审批时为空） |
| 5 | `public_host` | 字符串 | 服务端对外展示的公网域名或 IP |
| 6 | `pending_approval` | 对象（可空） | 若有进行中待办工单，含 `approval_id`、`request_type`、`created_at_ms` |
| 7 | `mappings` | 对象数组 | 每项含：`mapping_id`、`local_rule_id`、`mapping_slot`（16 位短句柄）、`protocol`、`target_ip`、`target_port`、`remark`、`public_port`（可空）、`status`、`target_health`、`active_conns`、`bytes_in`、`bytes_out`、`decision_note` |

#### 7. 其余控制消息契约
| 类型码与名称 | 字段明细 |
| :--- | :--- |
| `0x08 SessionTerminatePush`（S→C） | `1: reason_code`（终止原因枚举）、`2: message`（中文可读提示）、`3: allow_reconnect`（布尔，仅服务端维护重启时为 `true`，其余一律 `false`）。 |
| `0x09 Ping`（C→S） | `1: client_ts_ms`（客户端发送单调/UTC 毫秒时间戳）。 |
| `0x0A Pong`（S→C） | `1: echo_client_ts_ms`、`2: server_now_ms`。 |
| `0x0B TargetHealthReport`（C→S） | `1: mapping_id`、`2: health`（`ok` / `unreachable`）、`3: error_msg`（同类错误客户端节流 15 秒上报一次）。 |
| `0x0C GracefulCloseReq`（C→S） | `1: reason`（可选关闭说明，如用户主动退出）。 |
| `0x0D GracefulCloseAck`（S→C） | `1: released_ports_count`（本次释放的公网端口数量）。 |
| `0x0E ProtocolError`（双向） | `1: error_code`、`2: message`。 |

### 2.4 数据面二进制封装规范

#### 1. TCP 数据子流首帧与回执
服务端收到外部 TCP 连接并通过白名单后，主动打开一条新双向子流，写入变长紧凑首帧 `TcpOpenHeader`：

| 序号 | 长度 | 字段 | 说明 |
| :--- | :--- | :--- | :--- |
| 1 | 1 字节 | `stream_kind` | 固定 `0x10` 表示 TCP 数据流 |
| 2 | 1 字节 | `version` | 固定 `0x01` |
| 3 | 2 字节 | `mapping_slot` | 会话内无符号大端 16 位短句柄，映射至客户端本地规则 |
| 4 | 1 字节 | `addr_family` | `0x04` 表示 IPv4（后跟 4 字节）；`0x06` 表示 IPv6（后跟 16 字节） |
| 5 | 4 或 16 字节 | `src_ip` | 外部访问者源 IP 字节（用于客户端诊断日志记录） |
| 6 | 2 字节 | `src_port` | 外部访问者源端口（大端） |

客户端校验 `mapping_slot` 合法且已激活并尝试拨号内网目标（5 秒超时）后，回写 **1 字节回执 `TcpOpenAck`**：
- `0x00`：内网目标连接成功，后续直接进入双向原始字节流转发；
- `0x01`：内网目标拨号失败或超时（关闭子流并触发节流健康上报）；
- `0x02`：未知或未激活的 `mapping_slot`（安全拒绝并关闭子流）。

#### 2. UDP 数据报帧结构
- **QUIC 通道**：直接利用 QUIC 原生不可靠 Datagram 帧发送，每帧布局如下：
- **TLS/TCP 回落通道**：客户端建连后由服务端按需打开一条标识为 `stream_kind = 0x20` 的专用 UDP 复用双向子流，流内连续发送同一帧布局：

| 字节偏移 | 长度 | 字段 | 说明 |
| :--- | :--- | :--- | :--- |
| `0` | 2 字节 | `mapping_slot` | 会话内 16 位大端短句柄 |
| `2` | 4 字节 | `virtual_flow_id` | 服务端为外部 `(src_ip, src_port)` 分配的 32 位大端虚拟流编号 |
| `6` | 2 字节 | `payload_len` | 原始 UDP 载荷字节数，硬上限 `1350` 字节（超限丢弃并计数） |
| `8` | `payload_len` | `payload` | 原始 UDP 数据报载荷 |

### 2.5 核心交互时序（审批、增量变更与断网恢复）

```mermaid
sequenceDiagram
    participant C as 客户端核心
    participant S as 服务端
    participant A as 管理员 Web

    C->>S: HelloReq（标识 + 凭证 + 实例ID）
    S-->>C: HelloResp（accepted=true, approval_mode=manual）
    C->>S: SyncMappingsReq（2 条规则, 4h）
    S-->>C: SyncMappingsResp（pending_approval, approval_id）
    S-->>A: SSE: approval.created
    A->>S: POST /approvals/:id/approve（批准 4h）
    S-->>C: StateSnapshotPush（2 条映射均 listening + 公网端口 + expires_at）
    Note over C,S: 业务流量持续转发中，现场新增第 3 条映射
    C->>S: SyncMappingsReq（原 2 条 + 新增第 3 条）
    S-->>C: SyncMappingsResp（pending_approval；前 2 条继续 listening 不中断）
    Note over C,S: 现场切换 Wi-Fi 闪断 5 秒后重连
    C->>S: HelloReq（同标识 + 同实例ID）
    S-->>C: HelloResp（resumed=true，自动恢复原会话与原公网端口）
```

---

## 3. 管理平台 HTTP REST API 与 SSE 协议（`/api/v1`）

### 3.1 通用通信与安全约定
- **数据编码**：常规请求与响应统一使用 `application/json; charset=utf-8`；交付包下载返回 `application/zip` 并附带 `Content-Disposition` 与 `X-Package-SHA256` 响应头；GeoIP 与客户端制品上传使用 `multipart/form-data`。
- **认证与防 CSRF**：登录后通过 `Set-Cookie` 下发 `HttpOnly`、`SameSite=Lax`、`Secure`（HTTPS 时）会话 Cookie；所有非 `GET`/`HEAD` 写接口必须同时校验防 CSRF 自定义请求头（如 `X-Requested-With` 或与登录态绑定的 `X-CSRF-Token`）。
- **统一响应包结构**：
  - 成功响应：返回 `data` 字段（业务对象或分页结构）与 `trace_id`；删除或无内容操作可返回 `204` 或 `data: null`。
  - 分页查询参数：统一使用 `page`（默认 `1`）、`page_size`（默认 `20`，最大 `100`）、`keyword`（可选模糊搜索）。
  - 分页响应字段：`items`（当前页数组）、`total`（总数）、`page`、`page_size`。
  - 错误响应：返回对应语义 HTTP 状态码，响应体统一包含 `code`（全局错误码）、`message`（可读中文说明）、`trace_id`（排障追踪号）与可选 `details`（字段级校验错误列表）。

### 3.2 认证与初始化域
| 接口 | 认证 | 核心请求参数 / 请求体 | 核心响应体 | 典型错误码 |
| :--- | :--- | :--- | :--- | :--- |
| `GET /auth/status` | 公开 | 无 | `initialized`（是否已有管理员）、`authenticated`、`admin`（`id`、`username`、`last_login_at_ms`）、`csrf_token` | — |
| `POST /auth/setup` | 公开（仅未初始化时） | `username`（3–32 字符）、`password`（至少 10 位） | `admin` 摘要并下发会话 Cookie | `AUTH_ALREADY_INITIALIZED`、`VALIDATION_FAILED` |
| `POST /auth/login` | 公开 | `username`、`password` | `admin` 摘要、`csrf_token` 并下发 Cookie | `AUTH_INVALID_CREDENTIALS`、`AUTH_ACCOUNT_LOCKED`、`RATE_LIMITED` |
| `POST /auth/logout` | 需登录 | 无 | 空成功并清除 Cookie | `AUTH_UNAUTHORIZED` |
| `PUT /auth/password` | 需登录 | `current_password`、`new_password`（至少 10 位） | 空成功（自动吊销其他设备登录态） | `AUTH_INVALID_CREDENTIALS`、`VALIDATION_FAILED` |

### 3.3 总览与离线地理拓扑域
| 接口 | 认证 | 核心请求参数 | 核心响应体 |
| :--- | :--- | :--- | :--- |
| `GET /overview` | 需登录 | 无 | `summary`（`identity_total`、`online_sessions`、`pending_approvals`、`active_mappings`、`active_conns`、`port_pool_used`、`port_pool_total`、`rx_bps`（bits/s）、`tx_bps`（bits/s）、`bytes_in_total`、`bytes_out_total`）、`server_node`（公网主机、GeoIP 位置、服务端版本）、`map_nodes[]`（每个在线/近期离线会话的 `session_id`、`identity_id`、`identity_name`、`session_remark`、`status`、`remote_ip`、`geo_source`、`country_code`、`country`、`city`、`lat`、`lng`、`active_mappings`、`active_conns`、`expires_at_ms`、`rtt_ms`） |
| `GET /events/stream` | 需登录 | 可选 `Last-Event-ID` 头 | `text/event-stream` 实时事件流（详见第 3.9 节） |

### 3.4 标识管理与带标识客户端分发域
| 接口 | 认证 | 核心请求参数 / 请求体 | 核心响应体 | 典型错误码 |
| :--- | :--- | :--- | :--- | :--- |
| `GET /identities` | 需登录 | `page`、`page_size`、`keyword`、`group_tag`、`approval_mode`、`status` | 分页标识列表，每项附带 `online_session_count`、`active_mapping_count` | — |
| `POST /identities` | 需登录 | `name`（必填唯一）、`group_tag`、`remark`、`approval_mode`（`auto`/`manual`）、`max_concurrent_sessions`、`max_mappings_per_session`、`allowed_protocols`、`max_single_duration_sec`、`max_total_duration_sec`、`bandwidth_limit_kbps`、`total_expires_at_ms`（可空） | 新建的完整标识信息（不含密钥哈希） | `IDENTITY_NAME_EXISTS`、`VALIDATION_FAILED` |
| `GET /identities/:id` | 需登录 | 路径 `id` | 标识完整策略配置 + `active_sessions[]` 摘要 + `available_artifacts[]`（当前可供下载的平台架构列表） | `IDENTITY_NOT_FOUND` |
| `PUT /identities/:id` | 需登录 | 同创建字段（允许调整名称、策略、配额与总有效期） | 更新后的标识详情 | `IDENTITY_NOT_FOUND`、`IDENTITY_NAME_EXISTS` |
| `DELETE /identities/:id` | 需登录 | 路径 `id` | `disconnected_sessions` 数量（删除前自动强断全部在线会话） | `IDENTITY_NOT_FOUND` |
| `POST /identities/:id/toggle` | 需登录 | `status`（`enabled` / `disabled`） | 更新后状态与强断的会话数（禁用时生效） | `IDENTITY_NOT_FOUND` |
| `POST /identities/:id/rotate-secret` | 需登录 | 无 | `secret_version`（新版本号）、`disconnected_sessions`（被立即踢断的旧包会话数） | `IDENTITY_NOT_FOUND` |
| `GET /identities/:id/package` | 需登录 | 查询参数：`platform`（必填）、`arch`（必填） | `application/zip` 流（内含未篡改预签名客户端本体 + 同级 `portgate-bootstrap.json`） | `IDENTITY_NOT_FOUND`、`IDENTITY_DISABLED`、`ARTIFACT_NOT_AVAILABLE` |
| `POST /identities/:id/linux-bootstrap` | 需登录 | `arch`（`amd64`/`arm64`） | `command`（一行引导安装/启动命令）、`download_url`（短令牌地址）、`expires_at_ms`（10 分钟后失效） | `IDENTITY_NOT_FOUND`、`ARTIFACT_NOT_AVAILABLE` |
| `GET /bootstrap/linux/:token` | 一次性短令牌 | 路径 `token` | 动态生成的 Linux 引导脚本文本（首次成功读取后立即销毁令牌） | `TOKEN_INVALID_OR_EXPIRED` |

### 3.5 审批中心域
| 接口 | 认证 | 核心请求参数 / 请求体 | 核心响应体 | 典型错误码 |
| :--- | :--- | :--- | :--- | :--- |
| `GET /approvals` | 需登录 | `page`、`page_size`、`status`、`request_type`、`identity_id` | 分页工单列表，每项含：工单基础信息、所属标识名、会话元信息（来源 IP/地区/主机名/备注）、结构化申请差异内容 `payload` | — |
| `POST /approvals/:id/approve` | 需登录 | `granted_duration_sec`（可选，缺省采用申请时长）、`decision_note`（可选） | 更新后的工单详情 + 关联会话最新快照（含新分配的公网端口） | `APPROVAL_NOT_FOUND`、`APPROVAL_ALREADY_DECIDED`、`SESSION_NOT_ACTIVE`、`PORT_POOL_EXHAUSTED` |
| `POST /approvals/:id/reject` | 需登录 | `decision_note`（可选拒绝原因） | 更新后的工单详情 | `APPROVAL_NOT_FOUND`、`APPROVAL_ALREADY_DECIDED` |

### 3.6 会话与映射控制域
| 接口 | 认证 | 核心请求参数 / 请求体 | 核心响应体 | 典型错误码 |
| :--- | :--- | :--- | :--- | :--- |
| `GET /sessions` | 需登录 | `page`、`page_size`、`identity_id`、`status`、`platform`、`keyword` | 分页会话列表（含来源 IP、GeoIP、在线时长、倒计时、映射数与并发连接数） | — |
| `GET /sessions/:id` | 需登录 | 路径 `id` | 会话完整信息 + `mappings[]`（全部映射明细、公网端口、健康态、连接数、上下行流量）+ `access_rules[]`（会话级与映射级白名单）+ `approvals[]`（近期审批记录） | `SESSION_NOT_FOUND` |
| `POST /sessions/:id/disconnect` | 需登录 | `reason`（可选强断说明） | `released_ports_count` | `SESSION_NOT_FOUND`、`SESSION_ALREADY_CLOSED` |
| `POST /sessions/:id/adjust-ttl` | 需登录 | `mode`（`extend_sec` / `set_expires_at_ms`）、`value`、`note` | 更新后的 `expires_at_ms`（即时推送至客户端） | `SESSION_NOT_FOUND`、`SESSION_NOT_ACTIVE`、`VALIDATION_FAILED` |
| `POST /mappings/:id/toggle` | 需登录 | `paused`（布尔：`true` 停用监听但保留端口粘性、`false` 恢复监听） | 更新后的映射详情 | `MAPPING_NOT_FOUND`、`SESSION_NOT_ACTIVE` |
| `DELETE /mappings/:id` | 需登录 | 路径 `id` | 空成功（立即停听并释放端口入冷却，同步推送客户端） | `MAPPING_NOT_FOUND` |

### 3.7 端口池与来源白名单域
| 接口 | 认证 | 核心请求参数 / 请求体 | 核心响应体 | 典型错误码 |
| :--- | :--- | :--- | :--- | :--- |
| `GET /port-pool/config` | 需登录 | 无 | `ranges[]`（`start`、`end`）、`reserved_ports[]`、`cooldown_sec`、`stats`（总数、已分配、冷却中、可用数） | — |
| `PUT /port-pool/config` | 需登录 | `ranges[]`、`reserved_ports[]`、`cooldown_sec`（60–86400 秒） | 更新后的端口池配置与容量统计 | `VALIDATION_FAILED` |
| `GET /port-pool/leases` | 需登录 | `page`、`page_size`、`status`、`protocol`、`identity_id` | 分页端口租约列表（端口号、协议、状态、所属标识/会话/映射、冷却截止时间） | — |
| `GET /access-rules` | 需登录 | `scope_type`（可选）、`scope_id`（可选） | 白名单规则列表 | — |
| `POST /access-rules` | 需登录 | `scope_type`（`global`/`session`/`mapping`）、`scope_id`（非全局时必填）、`cidr`（必填合法 IPv4/IPv6 CIDR）、`remark` | 新建规则（即时热生效至数据面无锁快照） | `VALIDATION_FAILED`、`CIDR_INVALID`、`RULE_ALREADY_EXISTS` |
| `DELETE /access-rules/:id` | 需登录 | 路径 `id` | 空成功（即时热生效） | `ACCESS_RULE_NOT_FOUND` |

### 3.8 审计日志、系统设置与制品域
| 接口 | 认证 | 核心请求参数 / 请求体 | 核心响应体 | 典型错误码 |
| :--- | :--- | :--- | :--- | :--- |
| `GET /audit-logs` | 需登录 | `page`、`page_size`、`identity_id`、`event_type`、`from_ms`、`to_ms`、`keyword` | 分页审计日志列表 | — |
| `GET /system/settings` | 需登录 | 无 | `public_host`、`trusted_proxy_headers[]`、`enable_quic`、`geoip_city_status`（`embedded_only`/`active`/`failed`）、`geoip_updated_at_ms` | — |
| `PUT /system/settings` | 需登录 | `public_host`、`trusted_proxy_headers[]`、`enable_quic` | 更新后的系统设置 | `VALIDATION_FAILED` |
| `POST /system/geoip/upload` | 需登录 | `multipart/form-data` 上传 `file`（`.mmdb` 或 `.mmdb.gz`，上限 128 MiB） | 校验并热载后的 GeoIP 库元数据与生效状态 | `GEOIP_INVALID_DATABASE`、`PAYLOAD_TOO_LARGE` |
| `GET /system/artifacts` | 需登录 | 无 | 各平台架构当前生效与历史制品清单（含 `version`、`file_size`、`sha256`、`uploaded_at_ms`） | — |
| `POST /system/artifacts` | 需登录 | `multipart/form-data`：`platform`、`arch`、`version`、`file`（预签名可执行文件或 `.app` 压缩包） | 登记后的制品详情与服务端计算的 `sha256` | `VALIDATION_FAILED`、`ARTIFACT_INVALID_PACKAGE` |

### 3.9 SSE 实时事件流协议（`GET /api/v1/events/stream`）
- **连接与保活**：连接建立后服务端先推送 `connected` 事件；每 15 秒无业务事件时发送 SSE 心跳注释防止中间代理断连；每条事件携带单调递增 `id` 便于断线重连识别。
- **事件清单与载荷**：

| 事件名 | 触发时机 | 载荷关键字段 |
| :--- | :--- | :--- |
| `connected` | SSE 建立成功 | `server_now_ms`、`pending_approval_count` |
| `approval.created` | 收到新的待审批工单 | `approval_id`、`request_type`、`identity_id`、`identity_name`、`session_id`、`pending_approval_count` |
| `approval.decided` | 工单被批准、拒绝或自动取消 | `approval_id`、`status`、`session_id`、`pending_approval_count` |
| `session.updated` | 会话上线、恢复、状态变更、续期、到期或强断 | 完整 `map_node` 摘要对象 + `session_status` + `terminate_reason` |
| `mapping.updated` | 单条映射新增、启停、删除、端口变化或健康状态变化 | `session_id`、`mapping_id`、`status`、`public_port`、`target_health` |
| `traffic.tick` | 每 2 秒汇总一次活跃会话流量（无活跃流量时不发送） | `server_now_ms`、`global_rx_bps`（bits/s）、`global_tx_bps`（bits/s）、`sessions[]`（`session_id`、`rtt_ms`、`active_conns`、`mappings[]` 含 `mapping_id`、`active_conns`、`bytes_in`、`bytes_out`） |

---

## 4. Linux 本地控制套接字 IPC 协议（阶段一）

Linux 守护进程或前台进程在 `$XDG_RUNTIME_DIR/portgate.sock`（权限 `0600`）监听本机 CLI 连接，采用**单行 JSON（NDJSON）同步请求-响应模式**：

- **通用请求信封**：`cmd`（指令名）、`params`（指令参数对象）。
- **通用响应信封**：`ok`（布尔）、`code`（错误码）、`message`（说明）、`data`（结果对象）。

| `cmd` 指令名 | `params` 字段 | `data` 返回字段 |
| :--- | :--- | :--- |
| `status` | 无 | 完整 `ClientStateSnapshot` 快照对象（见第 5.2 节） |
| `reload` | `config_path`（可选，默认当前运行配置文件路径） | `added`、`updated`、`removed` 条数、`sync_result`（`applied` / `pending_approval`）与最新快照 |
| `renew` | `extend_duration_sec`（正整数秒）、`reason`（可选） | `result`（`approved` / `pending_approval` / `rejected`）、`new_expires_at_ms`、`message` |
| `probe` | `targets[]`（可选；省略时探测当前配置中全部映射） | `results[]`（每项含 `local_rule_id`、`protocol`、`target_ip`、`target_port`、`reachable`、`rtt_ms`、`error_msg`） |
| `export_logs` | `output_path`（目标 ZIP 输出路径） | `output_path`、`file_size`、`log_entries_count` |

---

## 5. 客户端配置文件与跨语言 C-ABI 协议（阶段一 & 阶段二）

### 5.1 配置文件字段规范

#### 1. 交付引导配置（`portgate-bootstrap.json`）
| 字段名 | 类型 | 必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `schema_version` | 整数 | 是 | 固定 `1` |
| `server_host` | 字符串 | 是 | 公网服务端域名或 IP |
| `server_port` | 整数 | 是 | 默认 `443` |
| `enable_quic` | 布尔 | 否 | 默认 `true` |
| `server_cert_sha256` | 字符串 | 否 | 自签场景固定证书指纹（64 位十六进制，使用公共 CA 证书时留空） |
| `identity_id` | 字符串 | 是 | 标识 UUID |
| `identity_name` | 字符串 | 是 | 标识展示名称 |
| `identity_secret` | 字符串 | 是 | 该标识专属凭证 |

#### 2. Linux 运行配置（`config.toml`）
| 配置段与字段 | 类型 | 必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `session.remark` | 字符串 | 否 | 本次会话备注（如“产线工控机-02”） |
| `session.default_duration` | 字符串 | 否 | 人类可读时长（如 `2h`、`30m`、`1d`），默认 `4h` |
| `mappings[].id` | 字符串 | 否 | 规则稳定 ID（缺省按协议+目标派生，热重载改目标时建议显式填写以保持端口粘性） |
| `mappings[].protocol` | 字符串 | 是 | `tcp` 或 `udp` |
| `mappings[].target` | 字符串 | 是 | `内网IP:端口`（IPv6 使用 `[地址]:端口`） |
| `mappings[].remark` | 字符串 | 否 | 映射用途备注 |

### 5.2 跨语言 C-ABI 状态快照与命令载荷（`client-ffi`）

#### 1. 统一返回约定
- 所有同步返回结果的 C-ABI 接口返回堆分配的 UTF-8 JSON 字符串（结构统一为 `ok`、`code`、`message`、`data`），调用方使用完毕后必须调用 `pg_string_free` 释放。
- `state_cb(snapshot_json_ptr, user_data)` 与 `log_cb(log_json_ptr, user_data)` 回调中的字符串指针仅在回调执行栈帧内有效，Swift / Windows 层必须在回调内立即拷贝为宿主语言字符串并异步投递至 UI 主线程。

#### 2. `ClientStateSnapshot` 完整字段契约
| 顶层字段 | 子字段清单 |
| :--- | :--- |
| `identity` | `loaded`（布尔）、`identity_id`、`identity_name`、`server_addr`、`approval_mode`、`quota`（`max_mappings_per_session`、`allowed_protocols`、`max_single_duration_sec`、`max_total_duration_sec`、`bandwidth_limit_kbps`） |
| `connection` | `phase`（`disconnected`/`connecting`/`connected`/`reconnecting`/`terminated`）、`transport`（`quic`/`tls`/`none`）、`rtt_ms`、`reconnect_in_sec`、`last_error_code`、`last_error_msg` |
| `session` | `session_id`、`session_remark`、`status`（全局会话状态枚举）、`remaining_sec`（权威剩余秒数）、`expires_at_ms`、`pending_approval`（`approval_id`/`request_type`/`created_at_ms`）、`terminate_reason`、`terminate_msg`、`expiring_soon`（剩余 ≤ 15 分钟时为 `true`） |
| `mappings[]` | `local_rule_id`、`mapping_id`（可空）、`protocol`、`target_ip`、`target_port`、`remark`、`public_addr`（格式 `主机:端口`，未分配时为空）、`status`、`target_health`、`probe_rtt_ms`（可空）、`probe_error`、`active_conns`、`bytes_in`、`bytes_out`、`decision_note` |

#### 3. `LogEvent` 回调对象字段
`ts_ms`（时间戳）、`level`（`info`/`warn`/`error`）、`module`（模块标签）、`message`（脱敏后的单行可读日志）。

---

## 6. 全局统一错误码表

所有接口层（隧道控制面、HTTP 管理 API、Linux IPC、C-ABI）共享以下规范错误码：

| 错误码 | 对应 HTTP | 触发场景与前端/客户端处理建议 |
| :--- | :--- | :--- |
| `VALIDATION_FAILED` | `400` | 参数缺失、格式非法、端口超界或 IP 不合法；展示具体字段校验原因。 |
| `AUTH_UNAUTHORIZED` | `401` | 管理员未登录或会话过期；前端跳转登录页。 |
| `AUTH_INVALID_CREDENTIALS` | `401` | 管理员账密错误或标识凭证不匹配；客户端停止自动重试并提示重新下载最新交付包。 |
| `AUTH_ACCOUNT_LOCKED` | `429` | 管理员连续输错密码触发锁定；展示剩余解锁倒计时。 |
| `AUTH_ALREADY_INITIALIZED` | `409` | 系统已完成管理员初始化，拒绝重复注册。 |
| `AUTH_CSRF_INVALID` | `403` | 缺少或无效的防 CSRF 请求头。 |
| `IDENTITY_NOT_FOUND` | `404` | 标识不存在或已被删除。 |
| `IDENTITY_NAME_EXISTS` | `409` | 标识名称重复。 |
| `IDENTITY_DISABLED` | `403` | 标识已被管理员禁用；客户端停止重连并明确提示联系管理员。 |
| `IDENTITY_EXPIRED` | `403` | 标识自身已过总有效期；客户端停止重连并提示。 |
| `IDENTITY_SECRET_ROTATED` | `401` | 标识凭证已轮换，旧交付包失效；客户端停止重连并提示导入新包。 |
| `QUOTA_MAX_SESSIONS_EXCEEDED` | `429` | 该标识当前在线并行会话数已达上限；拒绝新设备接入且不踢现有设备。 |
| `QUOTA_MAX_MAPPINGS_EXCEEDED` | `422` | 单会话映射数量超出上限；提示精简条目。 |
| `QUOTA_PROTOCOL_NOT_ALLOWED` | `403` | 提交了标识策略禁止的协议（如仅允许 TCP 却提交 UDP）。 |
| `QUOTA_DURATION_EXCEEDED` | `422` | 申请或续期时长超出单次或累计最长上限；提示可申请的最大剩余时长。 |
| `APPROVAL_NOT_FOUND` | `404` | 审批工单不存在。 |
| `APPROVAL_ALREADY_DECIDED` | `409` | 工单已被处理或自动取消；前端刷新审批列表。 |
| `SESSION_NOT_FOUND` | `404` | 会话不存在。 |
| `SESSION_NOT_ACTIVE` | `409` | 会话已关闭/已过期，不可再续期、调时或审批生效。 |
| `SESSION_EXPIRED` | `410` | 会话已到达统一到期时间；客户端展示“已到期”并允许重新发起新会话。 |
| `MAPPING_NOT_FOUND` | `404` | 映射不存在。 |
| `PORT_POOL_EXHAUSTED` | `503` | 公网端口池无可用非冷却端口；提示管理员扩容端口区间或清理闲置会话。 |
| `CIDR_INVALID` | `400` | 白名单 CIDR 格式非法。 |
| `ARTIFACT_NOT_AVAILABLE` | `404` | 服务端尚未上传对应平台架构的预签名客户端制品；引导管理员先在系统设置上传。 |
| `GEOIP_INVALID_DATABASE` | `400` | 上传的离线 GeoIP 文件损坏或格式不符合 MaxMindDB 规范。 |
| `TOKEN_INVALID_OR_EXPIRED` | `410` | Linux 一次性引导下载令牌已过期或已被消费。 |
| `PROTOCOL_VERSION_UNSUPPORTED` | `400` | 客户端协议主版本与服务端不兼容；提示下载最新客户端。 |
| `RATE_LIMITED` | `429` | 触发接口防爆破限流，请稍后重试。 |
| `INTERNAL_ERROR` | `500` | 服务端内部异常；前端展示 `trace_id` 供排障定位。 |
