# PortGate 详细设计文档（LLD v0.1）

> [!NOTE]
> 本文档承接 [需求文档（PRD v0.3）](./requirements.md)、[技术规格文档（Specification v0.1）](./specification.md) 与 [概要设计文档（HLD v0.1）](./high-level-design.md)，作为 **阶段一** 与 **阶段二** 直接编码实现的详细工程蓝图。

---

## 1. 全局设计约定

| 约定项 | 统一规范 | 说明 |
| :--- | :--- | :--- |
| **主键 ID** | UUID v7 字符串 | 内含时间戳前缀，天然按时间递增，兼顾全局唯一与 SQLite 索引局部性。 |
| **时间表示** | 统一 UTC 毫秒时间戳 | 服务端为唯一权威时钟源；客户端与前端仅基于服务端下发的当前时间戳与到期时间戳差值做本地倒计时递减并转本地时区展示。 |
| **错误格式** | 统一携带错误码、可读消息与追踪 ID | 所有 HTTP 接口与控制面错误均使用统一错误码集合，便于前端国际化与排障定位。 |
| **敏感数据** | 凭证仅存单向哈希、日志严格脱敏 | 标识密钥创建/轮换时生成 256 位密码学随机数，服务端仅持久化哈希；审计日志和运行日志禁止输出明文密码、凭证或转发载荷。 |
| **协议演进** | 帧头显式版本号 + 可选字段向后兼容 | 保障服务端升级后兼容旧版现场客户端并能在界面识别低版本。 |

---

## 2. 数据库详细设计（SQLite WAL）

启用 `journal_mode=WAL`、`foreign_keys=ON`、`busy_timeout=5000` 及单写连接池/串行事务策略，确保高并发下零锁冲突错误。

### 2.1 数据表详细字段规格

#### 表 1：`admin_users`（管理员账户）
| 字段名 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `id` | 文本，主键 | UUID v7 |
| `username` | 文本，非空，唯一 | 管理员登录名 |
| `password_hash` | 文本，非空 | Argon2id 哈希 |
| `failed_attempts` | 整数，默认 0 | 连续登录失败计数 |
| `locked_until_ms` | 整数，可空 | 失败锁定截止时间 |
| `last_login_at_ms` | 整数，可空 | 最近登录时间 |
| `created_at_ms` / `updated_at_ms` | 整数，非空 | 创建与更新时间 |

#### 表 2：`admin_sessions`（管理员 Web 会话）
| 字段名 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `id` | 文本，主键 | 会话 ID |
| `admin_id` | 文本，外键关联 `admin_users.id` | 所属管理员 |
| `token_hash` | 文本，非空，唯一索引 | Cookie 会话令牌 SHA-256 哈希 |
| `remote_ip` | 文本，非空 | 登录来源 IP |
| `user_agent` | 文本，非空 | 浏览器摘要 |
| `expires_at_ms` | 整数，非空，索引 | 登录态过期时间 |
| `revoked_at_ms` | 整数，可空 | 退出或强制失效时间 |
| `created_at_ms` | 整数，非空 | 创建时间 |

#### 表 3：`identities`（标识表）
| 字段名 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `id` | 文本，主键 | 标识 ID（UUID v7） |
| `name` | 文本，非空，唯一 | 可读标识名（如“A厂交付组-张三”） |
| `group_tag` | 文本，默认空串，索引 | 分组/项目标签 |
| `remark` | 文本，默认空串 | 备注说明 |
| `secret_hash` | 文本，非空 | 设备凭证单向哈希 |
| `secret_version` | 整数，默认 1 | 凭证版本号（轮换时自增并踢断旧版本会话） |
| `approval_mode` | 文本，非空 | 枚举：`auto`（自动通过）/ `manual`（需要审批） |
| `max_concurrent_sessions` | 整数，默认 3 | 单标识允许的最大并行会话数 |
| `max_mappings_per_session` | 整数，默认 10 | 单会话最大 Socket 映射条数 |
| `allowed_protocols` | 文本，非空 | 枚举：`tcp` / `udp` / `both` |
| `max_single_duration_sec` | 整数，默认 28800 | 单次申请或续期的最大秒数（默认 8 小时） |
| `max_total_duration_sec` | 整数，默认 86400 | 单会话累计最长有效秒数（默认 24 小时） |
| `bandwidth_limit_kbps` | 整数，默认 0 | 单隧道限速（0 表示不限速） |
| `total_expires_at_ms` | 整数，可空 | 标识自身总失效时间（为空表示长期有效） |
| `status` | 文本，非空，索引 | 枚举：`enabled` / `disabled` |
| `created_at_ms` / `updated_at_ms` | 整数，非空 | 创建与更新时间 |

#### 表 4：`sessions`（并行会话表）
| 字段名 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `id` | 文本，主键 | 会话 ID（UUID v7） |
| `identity_id` | 文本，外键关联 `identities.id`，索引 | 所属标识 |
| `instance_id` | 文本，非空 | 客户端本地持久化的设备实例唯一标识 |
| `secret_version` | 整数，非空 | 建立会话时使用的凭证版本 |
| `session_remark` | 文本，默认空串 | 现场在客户端填写的本次会话备注 |
| `hostname` | 文本，默认空串 | 客户端主机名 |
| `platform` | 文本，非空 | 枚举：`linux` / `macos` / `windows` |
| `arch` | 文本，非空 | 枚举：`amd64` / `arm64` |
| `client_version` | 文本，非空 | 客户端语义化版本号 |
| `remote_ip` | 文本，非空 | 归一化后的来源公网 IP |
| `geo_source` | 文本，非空 | 枚举：`geoip` / `lan` / `unknown` |
| `geo_country_code` / `geo_country` / `geo_city` | 文本，默认空串 | 离线 GeoIP 解析结果 |
| `geo_lat` / `geo_lng` | 浮点，可空 | 地理经纬度 |
| `status` | 文本，非空，索引 | 枚举：`pending_approval` / `active` / `pending_renewal` / `reconnecting` / `expired` / `rejected` / `force_closed` / `closed` |
| `expires_at_ms` | 整数，可空，索引 | 整次会话统一的到期时间（待首次审批时可为空） |
| `renew_count` | 整数，默认 0 | 已批准的续期次数 |
| `total_granted_sec` | 整数，默认 0 | 累计已授予总时长（用于校验累计天花板） |
| `last_heartbeat_at_ms` | 整数，非空 | 最近心跳时间 |
| `rtt_ms` | 整数，默认 0 | 控制通道往返延迟 |
| `grace_until_ms` | 整数，可空 | 断线或服务端重启后的重连宽限截止时间 |
| `terminate_reason` | 文本，默认空串 | 终结原因编码 |
| `created_at_ms` / `closed_at_ms` | 整数 | 创建与关闭时间 |

> [!IMPORTANT]
> **部分唯一索引约束**：在 `sessions` 表上对 `(identity_id, instance_id)` 在非终态（`status IN ('pending_approval', 'active', 'pending_renewal', 'reconnecting')`）建立部分唯一索引。该索引从数据库层保证：同一设备断线重连只能认领同一活跃会话，不同设备携带不同 `instance_id` 则自然并存为多个独立会话。

#### 表 5：`socket_mappings`（Socket 映射表）
| 字段名 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `id` | 文本，主键 | 映射 ID（UUID v7） |
| `session_id` | 文本，外键关联 `sessions.id`，索引 | 所属会话 |
| `local_rule_id` | 文本，非空 | 客户端侧稳定的规则唯一标识（用于增量比对） |
| `mapping_slot` | 整数，非空 | 会话内分配的 16 位短句柄（用于 UDP 数据报紧凑封装） |
| `protocol` | 文本，非空 | 枚举：`tcp` / `udp` |
| `target_ip` | 文本，非空 | 内网目标 IP（IPv4/IPv6） |
| `target_port` | 整数，非空 | 内网目标端口（1–65535） |
| `remark` | 文本，默认空串 | 目标用途备注 |
| `public_port` | 整数，可空 | 服务端自动分配的公网端口（待审批或已回收时可为空） |
| `status` | 文本，非空，索引 | 枚举：`pending_approval` / `listening` / `paused_by_admin` / `rejected` / `released` |
| `target_health` | 文本，默认 `unknown` | 枚举：`unknown` / `ok` / `unreachable` |
| `target_health_msg` | 文本，默认空串 | 最近一次内网拨号失败摘要 |
| `active_conns` | 整数，默认 0 | 活跃并发连接/UDP 虚拟流快照 |
| `bytes_in` / `bytes_out` | 整数，默认 0 | 累计入站（外部→内网）与出站（内网→外部）字节数 |
| `created_at_ms` / `updated_at_ms` | 整数，非空 | 创建与更新时间 |

> 唯一索引：`(session_id, local_rule_id)` 在非 `released`/`rejected` 状态下唯一；`(session_id, mapping_slot)` 唯一。

#### 表 6：`approval_requests`（审批工单表）
| 字段名 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `id` | 文本，主键 | 工单 ID |
| `identity_id` | 文本，外键，索引 | 所属标识 |
| `session_id` | 文本，外键，索引 | 关联会话 |
| `request_type` | 文本，非空 | 枚举：`new_session` / `mapping_delta` / `session_renew` |
| `payload_json` | 文本，非空 | 申请明细快照（新增/变更的映射列表或续期参数） |
| `requested_duration_sec` | 整数，可空 | 申请的有效时长或延长时间 |
| `granted_duration_sec` | 整数，可空 | 管理员最终批准的时长（支持调短或微调） |
| `status` | 文本，非空，索引 | 枚举：`pending` / `approved` / `rejected` / `cancelled` |
| `decision_note` | 文本，默认空串 | 审批备注或拒绝原因 |
| `created_at_ms` / `decided_at_ms` | 整数 | 申请与裁决时间 |

#### 表 7：`port_leases`（公网端口租约与冷却表）
| 字段名 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `port` | 整数，联合主键 | 公网端口号 |
| `protocol` | 文本，联合主键 | 枚举：`tcp` / `udp` |
| `status` | 文本，非空，索引 | 枚举：`allocated` / `cooling` |
| `mapping_id` | 文本，可空，唯一索引 | 当前占用映射 ID |
| `session_id` | 文本，可空，索引 | 当前占用会话 ID |
| `identity_id` | 文本，非空 | 当前或上次占用的标识 ID |
| `allocated_at_ms` | 整数，非空 | 分配时间 |
| `released_at_ms` | 整数，可空 | 释放时间 |
| `cooldown_until_ms` | 整数，可空，索引 | 冷却截止时间（仅 `cooling` 状态有效） |

#### 表 8：`access_rules`（公网来源 IP 白名单表）
| 字段名 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `id` | 文本，主键 | 规则 ID |
| `scope_type` | 文本，非空，索引 | 枚举：`global` / `session` / `mapping` |
| `scope_id` | 文本，默认空串，索引 | 作用域为 `global` 时为空，否则为会话或映射 ID |
| `cidr` | 文本，非空 | 归一化后的 IPv4/IPv6 CIDR |
| `enabled` | 布尔，默认 true | 是否启用 |
| `remark` | 文本，默认空串 | 备注（如“公司上海出口”） |
| `created_at_ms` | 整数，非空 | 创建时间 |

#### 表 9：`audit_logs`（审计日志表）
| 字段名 | 类型与约束 | 说明 |
| :--- | :--- | :--- |
| `id` | 文本，主键 | UUID v7（自带时间序） |
| `event_type` | 文本，非空，索引 | 事件编码（见第 4.5 节） |
| `actor_type` | 文本，非空 | `admin` / `identity` / `system` |
| `actor_name` | 文本，非空 | 管理员名、标识名或 `system` |
| `identity_id` / `session_id` / `mapping_id` | 文本，可空，索引 | 关联业务对象 |
| `remote_ip` | 文本，默认空串 | 触发来源 IP |
| `detail_json` | 文本，默认 `{}` | 脱敏后的结构化事件上下文 |
| `created_at_ms` | 整数，非空，索引 | 发生时间 |

#### 表 10：`system_settings` 与 `client_artifacts`
- `system_settings`：键值表（`key` 主键、`value_json`、`updated_at_ms`），存储：端口池区间列表、保留端口黑名单、冷却秒数、公网展示主机/域名、可信反代请求头列表、离线 GeoIP 城市库配置与状态。
- `client_artifacts`：`id`、`platform`、`arch`、`version`、`file_path`、`file_size`、`sha256`、`is_active`、`uploaded_at_ms`；对 `(platform, arch)` 在 `is_active=true` 时建唯一索引，确保每个平台架构有唯一的当前分发成品。

### 2.2 六大强一致事务边界
1. **自动建会话与端口分配**：端口试绑成功 → 单事务写入 `sessions`、`socket_mappings`、`port_leases`、`audit_logs` → 事务成功移交监听器，失败即刻释放试绑套接字。
2. **审批通过生效**：校验工单仍为 `pending` 且会话仍有效 → 试绑新增端口 → 单事务更新 `approval_requests`、`sessions`（写入/延长 `expires_at_ms`）、`socket_mappings`、`port_leases`、`audit_logs` → 移交监听器并推送快照。
3. **增量删改映射**：删改差异在单事务内原子落库，删除项先取消监听再更新租约为 `cooling`，新增/修改项仅在事务提交后激活。
4. **到期熔断与强断**：先触发内存取消令牌关停全部监听与转发流 → 单事务更新会话终态、释放映射、租约转 `cooling`、未处理工单置 `cancelled`、记审计日志。
5. **标识禁用或凭证轮换**：单事务更新 `identities` 并找出全部活跃会话 → 批量执行强断与端口冷却 → 推送终止消息。
6. **服务端重启清洗**：启动时单事务扫描残留非终态会话，已过期者直接结单入冷却，未过期者统一标记 `reconnecting` 并写入 `grace_until_ms = now + 60s`，待客户端重连恢复。

---

## 3. 通信协议与数据面帧详细设计

### 3.1 传输层与 ALPN 分流规格
- **TCP 443 统一接入**：TLS 1.3 证书配置 `ALPN = ["portgate-tunnel/1", "h2", "http/1.1"]`。
  - 协商为 `portgate-tunnel/1`：直接构建 Yamux 多路复用会话（服务端角色，最大单流接收窗口 1 MiB，全局连接窗口 16 MiB，强制为 0 号控制流保留独立发送队列优先级）；
  - 协商为 `h2` 或 `http/1.1`：移交 Axum HTTP 服务承载管理页面与 API。
- **UDP 443 可选 QUIC**：仅通告 `ALPN = ["portgate-tunnel/1"]`，禁用 0-RTT 防重放，启用不可靠 Datagram 扩展，传输保活 10 秒、空闲超时 30 秒。客户端优先探测 QUIC（超时 1.5 秒），超时或失败自动无缝切换至 TCP 443 TLS 主干。

### 3.2 控制面二进制帧结构与消息矩阵

控制面运行于客户端主动开启的首条双向流（控制子流），每帧结构固定为：
**帧头（10 字节）= 协议版本（1 字节，当前为 `1`）+ 消息类型码（1 字节）+ 关联序号 RequestID（4 字节无符号大端）+ 载荷长度（4 字节无符号大端，最大 1 MiB）**，后接 **CBOR 编码的结构化载荷**。

| 类型码 | 消息名称 | 方向 | 核心字段说明 |
| :--- | :--- | :--- | :--- |
| `0x01` | **HelloReq** | C → S | `identity_id`、`secret`、`instance_id`、`session_remark`、`hostname`、`platform`、`arch`、`client_version` |
| `0x02` | **HelloResp** | S → C | `accepted`、`error_code`、`error_msg`、`session_id`、`resumed`（是否恢复原会话）、`approval_mode`、`quota`（最大映射数、单次/累计时长上限、允许协议）、`server_now_ms`、`snapshot` |
| `0x03` | **SyncMappingsReq** | C → S | `session_remark`、`requested_duration_sec`（首次激活时必填）、`mappings[]`（`local_rule_id`、`protocol`、`target_ip`、`target_port`、`remark`） |
| `0x04` | **SyncMappingsResp** | S → C | `status`（`applied` / `pending_approval` / `rejected`）、`approval_id`、`error_code`、`error_msg`、`snapshot` |
| `0x05` | **RenewSessionReq** | C → S | `extend_duration_sec`、`reason` |
| `0x06` | **RenewSessionResp** | S → C | `status`（`approved` / `pending_approval` / `rejected`）、`approval_id`、`new_expires_at_ms`、`error_msg`、`snapshot` |
| `0x07` | **StateSnapshotPush** | S → C | `server_now_ms`、`session_status`、`expires_at_ms`、`public_host`、`pending_approval`（摘要）、`mappings[]`（含 `mapping_id`、`local_rule_id`、`mapping_slot`、`public_port`、`status`、`active_conns`、`bytes_in`、`bytes_out`、`decision_note`） |
| `0x08` | **SessionTerminatePush** | S → C | `reason_code`（`expired` / `admin_force_close` / `identity_disabled` / `secret_rotated` / `server_shutdown`）、`message`、`allow_reconnect`（仅维护重启为 true，其余均 false） |
| `0x09` | **Ping** | C → S | `client_ts_ms` |
| `0x0A` | **Pong** | S → C | `echo_client_ts_ms`、`server_now_ms` |
| `0x0B` | **TargetHealthReport** | C → S | `mapping_id`、`health`（`ok` / `unreachable`）、`error_msg` |
| `0x0C` | **GracefulCloseReq** | C → S | `reason` |
| `0x0D` | **GracefulCloseAck** | S → C | `released_ports_count` |
| `0x0E` | **ProtocolError** | 双向 | `error_code`、`message` |

> **心跳与断线判定规则**：客户端每 10 秒发一次 `Ping`，服务端立即回 `Pong`；客户端据此计算实时 RTT 并校准与服务端时钟偏移量。服务端连续 35 秒未收到该会话任何心跳或数据帧时判定连接失效，将会话转为 `reconnecting` 保留端口等待其在有效期内重连。

### 3.3 数据面转发协议细节

#### 1. TCP 子流首帧与流式转发
- **服务端发起**：外部访问者连入某公网 TCP 端口 → 通过白名单与并发上限校验 → 服务端在主干上打开一条新双向子流，写入紧凑首帧 `TcpOpenHeader`：**魔数与版本（2 字节）+ `mapping_slot`（2 字节）+ 外部来源 IP 类型与地址（5 或 17 字节）+ 外部来源端口（2 字节）**。
- **客户端响应**：客户端按 `mapping_slot` 查本地已确认激活的映射表（未命中或已停用直接拒绝，严禁转发任意目标） → 向目标内网 `target_ip:target_port` 发起限时 5 秒 TCP 拨号 → 回写 1 字节 `TcpOpenAck`（`0x00` 成功、`0x01` 目标不可达、`0x02` 映射无效）。
- **转发与计量**：收到 `0x00` 后进入双向异步流拷贝（默认 32 KiB 缓冲），经由该标识令牌桶限速器，原子递增 `bytes_in` / `bytes_out`；若目标不可达，客户端同时经控制流上报 `TargetHealthReport` 节流事件（同类错误 15 秒内合并上报一次，避免刷屏）。

#### 2. UDP 数据报封装与有界 NAT 映射
- **数据报帧结构**：**`mapping_slot`（2 字节）+ `virtual_flow_id`（4 字节无符号整型）+ 载荷长度（2 字节）+ 原始 UDP 载荷（最大 1350 字节）**，整包额外开销仅 8 字节。
- **服务端转发**：收到公网 UDP 包 → 校验来源白名单与载荷长度 ≤ 1350 字节 → 以 `(remote_ip, remote_port)` 查该映射的有界流表（最大 2048 项，空闲 60 秒淘汰，满表 LRU 淘汰）获取或分配 `virtual_flow_id` → 走 QUIC Datagram（优先）或主干上的专用 UDP 双向流发往客户端。
- **客户端转发**：以 `(mapping_slot, virtual_flow_id)` 复用独立本地 UDP Socket 转发至内网目标（同样有界 2048 项、60 秒空闲淘汰），异步监听该本地 Socket 回包后封装同 `mapping_slot` 与 `virtual_flow_id` 发回服务端，服务端查表原路回送外部访问者。

---

## 4. 服务端核心执行逻辑详细设计

### 4.1 增量映射差异比对与审批流转算法
当服务端收到 `SyncMappingsReq` 时，按以下步骤在会话级锁内执行：
1. **输入合法性预检**：检查每条规则的协议是否在标识 `allowed_protocols` 内、端口在 `1..=65535`、IP 为合法字面量、目标去重后总激活条数是否超过 `max_mappings_per_session`；不合法直接返回错误，不改动既有状态。
2. **集合差量拆解**（以 `local_rule_id` 为键，比对当前活跃/待审映射与请求列表）：
   - **待删除集（Removed）**：当前存在、请求不存在的条目 → 立即停用公网监听、断开该条所有转发流、端口转入冷却、记录审计。
   - **仅备注变化集（MetaOnly）**：协议与目标地址端口未变、仅备注变更 → 直接更新数据库备注，零中断。
   - **目标热切集（TargetChanged）**：协议不变、仅目标 IP 或端口变更 → 自动模式直接更新转发目标表并**保留原公网端口**（断开旧目标连接、新连接走新目标）；审批模式则保留旧目标持续工作，仅把变更提案写入 `mapping_delta` 工单。
   - **新增/换协议集（AddedOrReproto）**：自动模式立即调用端口池试绑分配新公网端口并启动监听；审批模式写入 `mapping_delta` 工单，原映射继续正常工作。
3. **首次激活时长裁决**：若会话尚无 `expires_at_ms`（首次申报），校验 `requested_duration_sec` 不超过 `max_single_duration_sec`、`max_total_duration_sec` 及标识总到期时间；自动模式立即写入 `expires_at_ms = now + duration` 并将状态置为 `active`；审批模式将工单类型设为 `new_session`，状态置为 `pending_approval`。

### 4.2 端口池无竞态分配与宿主机探测算法
1. 在进程内全局端口分配互斥锁内计算可用候选集：`配置端口区间` 减去 `保留端口表` 减去 `port_leases(allocated)` 减去 `port_leases(cooling 且 cooldown_until > now)`。
2. 若属于恢复旧会话或粘性保留，优先检查原端口是否仍归该映射/会话所有且未被外部占用。
3. 否则从随机游标起始顺序尝试候选端口：直接调用操作系统创建真实的 `TcpListener` 或 `UdpSocket` 绑定 `0.0.0.0:port`。
   - 若绑定返回地址已占用错误，记一条系统告警日志并顺移下一个候选端口；
   - 绑定成功后**保持套接字打开不释放**，立即开启数据库事务写入租约与映射表；
   - 事务提交成功后将该已绑定套接字所有权直接移交给数据面监听协程，从根本上消除“探测后再绑被抢占”的竞态窗口；若事务失败则立刻销毁套接字。

### 4.3 来源 IP 白名单三级匹配逻辑
在内存维护以原子指针指向的不可变白名单快照，管理端每次修改规则后全量重建并原子切换，数据面零锁查询：
1. 若当前 `mapping_id` 存在至少一条启用中的 `mapping` 级白名单 → **仅匹配该映射白名单**（命中放行，未命中拒绝）；
2. 否则若所属 `session_id` 存在至少一条启用中的 `session` 级白名单 → **仅匹配该会话白名单**；
3. 否则若存在至少一条启用中的 `global` 级白名单 → **匹配全局白名单**；
4. 若三级均未配置启用规则 → 默认放行。

### 4.4 离线 GeoIP 定位与聚合细节
- 启动时解压内嵌国家级离线库常驻内存作为兜底读取器；若配置了城市级离线库路径且文件校验合法，则加载为主读取器。
- 解析顺序：先归一化 IP（去端口、IPv4 映射 IPv6 还原） → 判定是否私有/回环/保留网段（命中直接返回 `lan`） → 依次查询城市主库与国家兜底库 → 国家库仅有国家代码时匹配内置国家中心经纬度表，保证地图总有落点。
- **地图同城聚合**：前端在渲染前按屏幕投影坐标距离阈值（如 24 像素内或同经纬度）合并多会话节点为聚合气泡，显示在线/总数角标，点击气泡展开该坐标下全部会话列表供管理员逐一查看或强断。

### 4.5 审计事件编码清单
统一记录以下 16 类关键审计事件：`admin.login_success`、`admin.login_failed`、`admin.password_changed`、`identity.created`、`identity.updated`、`identity.disabled`、`identity.secret_rotated`、`identity.package_downloaded`、`session.connected`、`session.resumed`、`session.expired`、`session.force_closed`、`session.closed`、`approval.approved`、`approval.rejected`、`mapping.changed`。

---

## 5. 管理员 Web 平台 API 与实时流详细设计

所有管理端接口统一前缀 `/api/v1`，除登录/初始化接口外均强制校验安全会话 Cookie 与防 CSRF 头。

### 5.1 接口路由矩阵

| 业务域 | 方法与路径 | 核心职责与输入/输出要点 |
| :--- | :--- | :--- |
| **认证** | `GET /auth/status` | 返回系统是否已初始化管理员、当前登录态信息。 |
| | `POST /auth/setup` | 仅当无管理员时允许创建首个管理员账户。 |
| | `POST /auth/login` / `POST /auth/logout` | 账密校验（带失败锁定限流）下发安全 Cookie / 销毁会话。 |
| | `PUT /auth/password` | 校验旧密码并更新密码，同时吊销其他旧管理会话。 |
| **总览与地图** | `GET /overview` | 返回核心指标卡片、端口池占用率、待审批数、公网服务器位置及全部会话地图节点与连线快照。 |
| | `GET /events/stream` | **SSE 实时事件流**，推送：`approval.created`、`approval.decided`、`session.updated`、`mapping.updated`、`traffic.tick`（2 秒聚合一次活跃流量快照）。 |
| **标识管理** | `GET /identities` | 分页列表（支持关键字、分组标签、审批模式、启停状态筛选，附带各标识当前在线会话数）。 |
| | `POST /identities` | 创建标识并自动生成高强度随机密钥（支持配置全部审批与配额策略）。 |
| | `GET / PUT / DELETE /identities/:id` | 查看标识详情（含旗下会话概览）、修改策略与配额、删除标识（删除前级联强断）。 |
| | `POST /identities/:id/toggle` | 启用或禁用标识（禁用瞬间强断其名下全部在线会话）。 |
| | `POST /identities/:id/rotate-secret` | 轮换标识密钥，旧凭证在线会话立即断开、旧交付包失效。 |
| | `GET /identities/:id/package` | 查询参数指定 `platform` 与 `arch`，内存实时流式打包并返回含引导配置与未篡改签名客户端的 ZIP。 |
| | `POST /identities/:id/linux-bootstrap` | 生成 10 分钟有效、用后即焚的一次性 Linux 引导安装命令与短令牌 URL。 |
| **审批中心** | `GET /approvals` | 分页查询待审批与历史工单（支持状态、工单类型、标识筛选）。 |
| | `POST /approvals/:id/approve` | 批准工单（可选传入调整后的时长与批复备注），触发端口分配与状态推送。 |
| | `POST /approvals/:id/reject` | 拒绝工单（必填或选填原因），即时反馈至现场客户端。 |
| **会话与映射** | `GET /sessions` / `GET /sessions/:id` | 分页查询会话列表 / 查看单会话完整元信息、全部映射表、并发连接数与流量。 |
| | `POST /sessions/:id/disconnect` | 管理员强制断开指定会话并立即释放端口入冷却。 |
| | `POST /sessions/:id/adjust-ttl` | 管理员手动延长或缩短会话统一到期时间。 |
| | `POST /mappings/:id/toggle` | 单独停用或恢复某一条映射。 |
| | `DELETE /mappings/:id` | 管理员直接删除单条映射并回收端口。 |
| **端口池与白名单** | `GET / PUT /port-pool/config` | 读写端口池区间、保留端口与冷却秒数。 |
| | `GET /port-pool/leases` | 分页查看当前全部已分配及冷却中端口租约。 |
| | `GET / POST / DELETE /access-rules` | 按 `scope_type` 与 `scope_id` 管理全局、会话级、单映射级来源 IP 白名单 CIDR。 |
| **审计与系统** | `GET /audit-logs` | 按标识、事件类型、时间区间分页查询审计日志。 |
| | `GET / PUT /system/settings` | 读写公网展示地址、可信反代 IP 头、GeoIP 城市库配置。 |
| | `POST /system/geoip/upload` | 上传离线 `.mmdb` / `.mmdb.gz` 城市库，校验通过后无锁热替换。 |
| | `GET / POST /system/artifacts` | 查看及上传/更新各平台预签名客户端制品并自动校验 SHA-256。 |

### 5.2 前端模块与实时状态融合设计
- **页面与状态划分**：采用 TanStack Query 管理全部接口缓存，外加一个全局单例 SSE 监听器：
  - 收到 `approval.created`：立即失效待审批角标与审批列表并弹出桌面轻提示（Toast）；
  - 收到 `session.updated` / `mapping.updated`：增量更新总览地图节点与对应详情页缓存；
  - 收到 `traffic.tick`：直接就地更新内存中的连接数与流量速率，不触发整个页面骨架重渲染；
  - 浏览器页签切到后台或网络中断时自动重连 SSE 并执行一次全量缓存校准。
- **高危操作二次确认**：执行“禁用标识”“轮换凭证”“强断会话”前，弹窗明确展示当前受影响的活跃会话数和活跃连接数，防止误断现场重要作业。

---

## 6. 客户端核心、FFI 契约与三端详细设计

### 6.1 配置文件与本地目录规范

#### 1. 随交付包分发的引导配置文件（`portgate-bootstrap.json`）
包含以下字段（只读导入，不存运行时状态）：
- `schema_version`（版本 `1`）
- `server_host`（公网域名或 IP）
- `server_port`（默认 `443`）
- `enable_quic`（布尔，默认 `true`）
- `server_cert_sha256`（可选自签证书指纹固定，公网标准 CA 证书时留空）
- `identity_id`（标识 ID）
- `identity_name`（可读标识名）
- `identity_secret`（该标识专属凭证）

#### 2. 各平台运行时用户目录规范（严禁写入签名程序所在目录）
- **Linux**：`~/.config/portgate/`（若以 root 服务运行则为 `/etc/portgate/`），本机控制套接字位于 `$XDG_RUNTIME_DIR/portgate.sock`（回退 `/tmp/portgate-<uid>.sock`，权限严格设为 `0600`）。
- **macOS**：`~/Library/Application Support/PortGate/`（存放导入后的引导凭证、持久化的 `instance_id`、Socket 草稿与日志目录）。
- **Windows**：`%LOCALAPPDATA%\PortGate\`（存放引导凭证、`instance_id`、Socket 草稿与日志目录，普通用户权限直接读写）。

> **首次自动导入算法**：启动时优先检测程序/App 同级目录是否存在 `portgate-bootstrap.json`；若存在且本地尚无凭证（或引导文件中的 `identity_id` / `identity_secret` 更新），原子写入用户配置目录（Unix 下权限 `0600`），并自动生成首次 `instance_id`（UUID v4）持久化保存；后续即使移动或清理原下载目录仍可正常工作。

### 6.2 统一状态快照与跨语言 C-ABI 契约（阶段二基础）

#### 1. `ClientStateSnapshot` 权威状态结构
核心每次状态变更或每秒（倒计时跳动/流量更新）生成不可变 JSON 快照推送给上层 UI：
- `identity`：`identity_id`、`identity_name`、`server_addr`、`approval_mode`、`quota`
- `connection`：`phase`（`disconnected` / `connecting` / `connected` / `reconnecting` / `terminated`）、`transport`（`quic` / `tls`）、`rtt_ms`、`reconnect_in_sec`、`last_error`
- `session`：`session_id`、`session_remark`、`status`、`remaining_sec`、`expires_at_ms`、`pending_approval_type`、`terminate_reason`
- `mappings[]`：`local_rule_id`、`protocol`、`target_ip`、`target_port`、`remark`、`public_addr`、`status`、`target_health`、`probe_rtt_ms`、`active_conns`、`bytes_in`、`bytes_out`、`decision_note`

#### 2. C-ABI 导出接口清单（`client-ffi`）
| 导出接口 | 职责 | 线程与内存约定 |
| :--- | :--- | :--- |
| `pg_core_create(config_dir, bootstrap_hint_dir, state_cb, log_cb, user_data)` | 创建核心实例并启动内部独立异步运行时，返回不透明句柄 | `state_cb` 与 `log_cb` 在后台线程触发，上层禁止在回调内阻塞，须派发至 UI 主线程；回调传出的字符串仅在回调期间有效，上层须即时复制。 |
| `pg_core_destroy(handle)` | 触发优雅断开、关闭异步运行时并释放全部资源 | 阻塞等待优雅退出完成（上限 3 秒）后安全销毁句柄。 |
| `pg_core_import_bootstrap(handle, file_path)` | 手动导入新的引导配置文件（支持切换标识或更新轮换后的凭证） | 若当前已连线则先优雅断开旧会话，导入后更新快照。 |
| `pg_core_connect(handle, session_remark, duration_sec, mappings_json)` | 启动会话并申报初始 Socket 列表与期望有效期 | 非阻塞提交命令，状态结果通过 `state_cb` 异步通知。 |
| `pg_core_sync_mappings(handle, session_remark, mappings_json)` | 运行中增量增删改 Socket 列表 | 触发增量同步，不中断未变更映射。 |
| `pg_core_renew(handle, extend_sec, reason)` | 发起整次会话续期 | 结果（自动通过 / 等待审批 / 拒绝）经 `state_cb` 通知。 |
| `pg_core_probe_targets(handle, targets_json)` | 异步并发探测指定内网目标连通性 | 返回探测结果与毫秒耗时并回写对应映射的预检字段。 |
| `pg_core_disconnect(handle)` | 发送优雅关闭并断开当前会话 | 服务端立即释放公网端口。 |
| `pg_core_get_snapshot(handle)` | 同步拉取当前最新状态快照 JSON | 返回堆分配 C 字符串，调用方使用后必须调用 `pg_string_free` 释放。 |
| `pg_core_export_logs(handle, output_zip_path)` | 导出本地环形日志与脱敏诊断摘要为 ZIP | 用于现场发送给管理员排查故障。 |
| `pg_string_free(ptr)` | 释放所有由 Rust 侧分配返回的字符串 | 严禁使用宿主语言 `free` 释放。 |

### 6.3 Linux CLI 详细规格（阶段一）

#### 1. 声明式配置文件（`config.toml`）
分为三个清晰段落：
- `[session]`：本次会话备注（`remark`）、默认申请时长（`default_duration`，如 `4h`）；
- `[[mappings]]`（数组，可重复多条）：规则 ID（可选，省略时按内容稳定派生）、协议（`tcp` / `udp`）、目标地址（`target`，如 `192.168.1.50:22`）、备注（`remark`）。

#### 2. CLI 子命令矩阵
| 命令 | 功能说明 | 交互方式 |
| :--- | :--- | :--- |
| `portgate run [--config path] [--duration 4h]` | 前台启动客户端并拉起本机控制套接字；收到 `SIGINT`/`SIGTERM` 时发送优雅断开后退出 | 直接运行 `client-core` |
| `portgate status [--json]` | 以整齐表格输出当前标识、连接通道（QUIC/TLS）、RTT、会话状态、剩余倒计时、每条内网目标与对应的公网端口及实时流量 | 经 Unix 域套接字查询运行中主进程 |
| `portgate reload` | 重新读取配置文件并向服务端发起增量热更新，输出变更摘要（新增/修改/删除/待审批） | 经 Unix 域套接字触发无中断重载 |
| `portgate renew --duration 2h [--reason "..."]` | 为当前活跃会话发起一键续期，输出最新到期时间或“已提交等待审批”提示 | 经 Unix 域套接字触发 |
| `portgate probe [--config path]` | 对配置文件中所有内网目标执行本地连通性预检并逐行打印通断状态与耗时 | 本地直测，不依赖服务端在线 |
| `portgate export-logs --out path.zip` | 导出本地诊断日志包 | 经控制套接字或直接打包日志目录 |
| `portgate service install / uninstall / start / stop` | 自动生成并管理 systemd 服务单元文件（含配置文件绝对路径与开机自启） | 仅 Linux 系统服务管理 |

### 6.4 macOS 27 SwiftUI 原生端详细规格（阶段二）
- **工程形态**：Xcode 工程基于 **macOS 27 SDK**，纯 SwiftUI 声明式视图，通过静态库与 C 头文件直接链接 Rust `client-ffi`（支持 Apple Silicon 与 Universal 构建）。
- **核心状态桥接**：单个 `@MainActor` 观测对象封装不透明句柄生命周期；接收 Rust 回调后解码 JSON 快照并更新视图绑定状态；应用终止钩子（`applicationWillTerminate`）确保退出前调用 `pg_core_destroy` 释放服务端端口。
- **窗口与菜单栏联动**：
  - 主窗口采用清晰的四段布局：身份与控制顶栏 → 统一有效期倒计时与续期条（临近 15 分钟自动发系统本地通知） → 可编辑 Socket 映射表格（行内协议切换、地址输入、预检灯、公网地址与一键复制、连接数/流量、状态徽章） → 底部折叠日志视图；
  - 菜单栏（`MenuBarExtra`）常驻显示连接状态圆点与剩余倒计时，点击展开快捷复制每条公网地址、一键续期 1 小时/2 小时、打开主窗口与彻底退出；
  - 支持直接拖放新的 `portgate-bootstrap.json` 到窗口以一键切换标识。

### 6.5 Windows 轻量原生 UI 详细规格（阶段二）
- **实现架构**：推荐采用 **Slint（Rust 原生编译后端，软件/FemtoVG/Skia 轻量渲染）** 直接与 `client-core` 静态编译为**单个独立 `.exe`**（无需 WebView2、无需 Electron、无需额外部署 DLL、无 UAC 管理员弹窗）；如后续需要纯系统原生控件风格，无缝切换到 Win32/WinUI 3 壳调用同一 `client-ffi` 动态库。
- **窗口与托盘体验**：
  - 主窗口四段布局与 macOS 端保持完全一致的操作语义；
  - 启用 Windows 系统托盘图标与托盘通知（临近到期提醒、审批通过/拒绝提醒）；
  - 点击右上角关闭按钮默认隐藏至托盘保持隧道运行（首次弹窗提示），托盘右键菜单提供“打开主窗口 / 复制公网清单 / 快捷续期 / 退出并断开隧道”。

---

## 7. 测试与质量验证详细方案

所有模块在合入前必须通过严格自动化测试，严禁跳过边界用例：

| 测试层级 | 核心覆盖场景 |
| :--- | :--- |
| **协议与核心单测** | 控制帧编解码与超大帧拦截；增量差异计算（增/删/改目标/仅改备注/换协议）；审批双模式裁决矩阵；CIDR 白名单三级覆盖与 IPv4/IPv6 边界；时钟偏移下剩余倒计时校准；端口池粘性、宿主机占用跳过、冷却期内隔离与到期恢复。 |
| **服务端集成测试** | 单端口 TLS 443 ALPN 同时承载 HTTPS 管理请求与隧道客户端连接；同一标识双实例并行上线互不顶号；单实例断网重连保留原端口与原倒计时；“需要审批”模式下运行中新增映射不中断既有大流量连接；到期后 2 秒内切断活跃 TCP/UDP 转发流并释放端口入冷却；轮换凭证瞬间踢断旧连接；白名单拒绝非法来源 IP。 |
| **数据面压力与健壮性测试** | 单连接并发 50+ TCP 子流跑满带宽时，0 号控制流心跳 RTT 稳定不超时；UDP 高频小包与随机源地址泛洪下 NAT 表严格不超 2048 上限且空闲 60 秒内存归零；服务端强杀重启后宽限恢复与超时清理验证。 |
| **前端与 FFI 专项测试** | 前端 API 契约、SSE 状态合并、离线地图聚类与审批交互测试；阶段二 `client-ffi` 多线程并发调用与内存泄漏检测（AddressSanitizer / Valgrind 级别校验）。 |
| **阶段二跨平台真机验收** | macOS 27 真机签名后无拦截启动 + 引导配置自动导入 + 菜单栏交互；Windows 10/11 真机普通用户解压双击运行 + 托盘常驻；三端真机同时挂在同一标识下与公网服务器完成全链路联调。 |
