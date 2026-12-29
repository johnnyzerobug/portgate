use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::{BufMut, Bytes, BytesMut};
use ciborium::value::{Integer, Value};
use portgate_protocol::*;

fn assert_enum_roundtrip<T>(all: &[T], expected_wires: &[&str])
where
    T: Copy + Eq + std::fmt::Debug + serde::Serialize + serde::de::DeserializeOwned + std::str::FromStr + std::fmt::Display,
    <T as std::str::FromStr>::Err: std::fmt::Debug,
{
    assert_eq!(all.len(), expected_wires.len());
    for (&variant, &wire) in all.iter().zip(expected_wires.iter()) {
        assert_eq!(variant.to_string(), wire);
        let parsed: T = wire.parse().expect("FromStr parse");
        assert_eq!(parsed, variant);
        let json = serde_json::to_string(&variant).expect("serialize enum");
        assert_eq!(json, format!("\"{wire}\""));
        let decoded: T = serde_json::from_str(&json).expect("deserialize enum");
        assert_eq!(decoded, variant);
    }
}

#[test]
fn all_fourteen_global_enums_and_helpers_match_spec() {
    // 1. approval_mode
    assert_enum_roundtrip(ApprovalMode::ALL, &["auto", "manual"]);

    // 2. protocol
    assert_enum_roundtrip(MappingProtocol::ALL, &["tcp", "udp"]);

    // 3. allowed_protocols + helper
    assert_enum_roundtrip(AllowedProtocols::ALL, &["tcp", "udp", "both"]);
    assert!(AllowedProtocols::Tcp.allows(MappingProtocol::Tcp));
    assert!(!AllowedProtocols::Tcp.allows(MappingProtocol::Udp));
    assert!(!AllowedProtocols::Udp.allows(MappingProtocol::Tcp));
    assert!(AllowedProtocols::Udp.allows(MappingProtocol::Udp));
    assert!(AllowedProtocols::Both.allows(MappingProtocol::Tcp));
    assert!(AllowedProtocols::Both.allows(MappingProtocol::Udp));

    // 4. identity_status + helper
    assert_enum_roundtrip(IdentityStatus::ALL, &["enabled", "disabled"]);
    assert!(IdentityStatus::Enabled.is_enabled());
    assert!(!IdentityStatus::Disabled.is_enabled());

    // 5. session_status + helper
    assert_enum_roundtrip(
        SessionStatus::ALL,
        &[
            "pending_approval",
            "active",
            "pending_renewal",
            "reconnecting",
            "expired",
            "rejected",
            "force_closed",
            "closed",
        ],
    );
    assert!(!SessionStatus::PendingApproval.is_terminal());
    assert!(!SessionStatus::Active.is_terminal());
    assert!(!SessionStatus::PendingRenewal.is_terminal());
    assert!(!SessionStatus::Reconnecting.is_terminal());
    assert!(SessionStatus::Expired.is_terminal());
    assert!(SessionStatus::Rejected.is_terminal());
    assert!(SessionStatus::ForceClosed.is_terminal());
    assert!(SessionStatus::Closed.is_terminal());

    // 6. mapping_status
    assert_enum_roundtrip(
        MappingStatus::ALL,
        &[
            "pending_approval",
            "listening",
            "paused_by_admin",
            "rejected",
            "released",
        ],
    );
    assert!(MappingStatus::Listening.is_active_rule());
    assert!(MappingStatus::PendingApproval.is_active_rule());
    assert!(MappingStatus::PausedByAdmin.is_active_rule());
    assert!(!MappingStatus::Rejected.is_active_rule());
    assert!(!MappingStatus::Released.is_active_rule());

    // 7. target_health
    assert_enum_roundtrip(TargetHealth::ALL, &["unknown", "ok", "unreachable"]);

    // 8. approval_type
    assert_enum_roundtrip(
        ApprovalType::ALL,
        &["new_session", "mapping_delta", "session_renew"],
    );

    // 9. approval_status
    assert_enum_roundtrip(
        ApprovalStatus::ALL,
        &["pending", "approved", "rejected", "cancelled"],
    );
    assert!(!ApprovalStatus::Pending.is_decided());
    assert!(ApprovalStatus::Approved.is_decided());
    assert!(ApprovalStatus::Rejected.is_decided());
    assert!(ApprovalStatus::Cancelled.is_decided());

    // 10. lease_status
    assert_enum_roundtrip(LeaseStatus::ALL, &["allocated", "cooling"]);

    // 11. scope_type
    assert_enum_roundtrip(ScopeType::ALL, &["global", "session", "mapping"]);

    // 12. geo_source
    assert_enum_roundtrip(GeoSource::ALL, &["geoip", "lan", "unknown"]);

    // 13. terminate_reason + reconnect helper
    assert_enum_roundtrip(
        TerminateReason::ALL,
        &[
            "expired",
            "admin_force_close",
            "identity_disabled",
            "secret_rotated",
            "server_shutdown",
            "client_closed",
        ],
    );
    assert!(TerminateReason::ServerShutdown.allows_reconnect());
    for reason in TerminateReason::ALL {
        if *reason != TerminateReason::ServerShutdown {
            assert!(!reason.allows_reconnect());
        }
    }

    // 14. platform & arch
    assert_enum_roundtrip(Platform::ALL, &["linux", "macos", "windows"]);
    assert_enum_roundtrip(Arch::ALL, &["amd64", "arm64", "universal"]);
    assert!(Arch::Universal.is_valid_for_platform(Platform::Macos));
    assert!(!Arch::Universal.is_valid_for_platform(Platform::Linux));
    assert!(!Arch::Universal.is_valid_for_platform(Platform::Windows));
    assert!(!Arch::Universal.is_runtime_arch());
    assert!(Arch::Amd64.is_runtime_arch());
    assert!(Arch::Arm64.is_runtime_arch());

    // Auxiliary & 16 audit event codes
    assert_enum_roundtrip(
        SyncMappingsResult::ALL,
        &["applied", "pending_approval", "rejected"],
    );
    assert_enum_roundtrip(
        RenewSessionResult::ALL,
        &["approved", "pending_approval", "rejected"],
    );
    assert_enum_roundtrip(
        ConnectionPhase::ALL,
        &["disconnected", "connecting", "connected", "reconnecting", "terminated"],
    );
    assert_enum_roundtrip(TransportKind::ALL, &["quic", "tls", "none"]);
    assert_enum_roundtrip(LogLevel::ALL, &["info", "warn", "error"]);
    assert_enum_roundtrip(ActorType::ALL, &["admin", "identity", "system"]);
    assert_enum_roundtrip(
        GeoipCityStatus::ALL,
        &["embedded_only", "active", "failed"],
    );
    assert_enum_roundtrip(AdjustTtlMode::ALL, &["extend_sec", "set_expires_at_ms"]);
    assert_enum_roundtrip(
        AuditEventType::ALL,
        &[
            "admin.login_success",
            "admin.login_failed",
            "admin.password_changed",
            "identity.created",
            "identity.updated",
            "identity.disabled",
            "identity.secret_rotated",
            "identity.package_downloaded",
            "session.connected",
            "session.resumed",
            "session.expired",
            "session.force_closed",
            "session.closed",
            "approval.approved",
            "approval.rejected",
            "mapping.changed",
        ],
    );
}

#[test]
fn all_thirty_four_error_codes_serialize_with_exact_http_status_and_messages() {
    let expected: &[(ErrorCode, &str, u16)] = &[
        (ErrorCode::ValidationFailed, "VALIDATION_FAILED", 400),
        (ErrorCode::AuthUnauthorized, "AUTH_UNAUTHORIZED", 401),
        (ErrorCode::AuthInvalidCredentials, "AUTH_INVALID_CREDENTIALS", 401),
        (ErrorCode::AuthAccountLocked, "AUTH_ACCOUNT_LOCKED", 429),
        (ErrorCode::AuthAlreadyInitialized, "AUTH_ALREADY_INITIALIZED", 409),
        (ErrorCode::AuthCsrfInvalid, "AUTH_CSRF_INVALID", 403),
        (ErrorCode::IdentityNotFound, "IDENTITY_NOT_FOUND", 404),
        (ErrorCode::IdentityNameExists, "IDENTITY_NAME_EXISTS", 409),
        (ErrorCode::IdentityDisabled, "IDENTITY_DISABLED", 403),
        (ErrorCode::IdentityExpired, "IDENTITY_EXPIRED", 403),
        (ErrorCode::IdentitySecretRotated, "IDENTITY_SECRET_ROTATED", 401),
        (ErrorCode::QuotaMaxSessionsExceeded, "QUOTA_MAX_SESSIONS_EXCEEDED", 429),
        (ErrorCode::QuotaMaxMappingsExceeded, "QUOTA_MAX_MAPPINGS_EXCEEDED", 422),
        (ErrorCode::QuotaProtocolNotAllowed, "QUOTA_PROTOCOL_NOT_ALLOWED", 403),
        (ErrorCode::QuotaDurationExceeded, "QUOTA_DURATION_EXCEEDED", 422),
        (ErrorCode::ApprovalNotFound, "APPROVAL_NOT_FOUND", 404),
        (ErrorCode::ApprovalAlreadyDecided, "APPROVAL_ALREADY_DECIDED", 409),
        (ErrorCode::SessionNotFound, "SESSION_NOT_FOUND", 404),
        (ErrorCode::SessionNotActive, "SESSION_NOT_ACTIVE", 409),
        (ErrorCode::SessionExpired, "SESSION_EXPIRED", 410),
        (ErrorCode::MappingNotFound, "MAPPING_NOT_FOUND", 404),
        (ErrorCode::PortPoolExhausted, "PORT_POOL_EXHAUSTED", 503),
        (ErrorCode::CidrInvalid, "CIDR_INVALID", 400),
        (ErrorCode::ArtifactNotAvailable, "ARTIFACT_NOT_AVAILABLE", 404),
        (ErrorCode::GeoipInvalidDatabase, "GEOIP_INVALID_DATABASE", 400),
        (ErrorCode::TokenInvalidOrExpired, "TOKEN_INVALID_OR_EXPIRED", 410),
        (ErrorCode::ProtocolVersionUnsupported, "PROTOCOL_VERSION_UNSUPPORTED", 400),
        (ErrorCode::RateLimited, "RATE_LIMITED", 429),
        (ErrorCode::InternalError, "INTERNAL_ERROR", 500),
        (ErrorCode::SessionAlreadyClosed, "SESSION_ALREADY_CLOSED", 409),
        (ErrorCode::RuleAlreadyExists, "RULE_ALREADY_EXISTS", 409),
        (ErrorCode::AccessRuleNotFound, "ACCESS_RULE_NOT_FOUND", 404),
        (ErrorCode::PayloadTooLarge, "PAYLOAD_TOO_LARGE", 413),
        (ErrorCode::ArtifactInvalidPackage, "ARTIFACT_INVALID_PACKAGE", 400),
    ];

    assert_eq!(ErrorCode::ALL.len(), 34);
    assert_eq!(expected.len(), ErrorCode::ALL.len());

    for &(code, wire, status) in expected {
        assert_eq!(code.as_str(), wire);
        assert_eq!(code.http_status(), status);
        assert!(!code.default_message().is_empty());
        assert_eq!(wire.parse::<ErrorCode>().expect("parse ErrorCode"), code);
        let json = serde_json::to_string(&code).expect("serialize ErrorCode");
        assert_eq!(json, format!("\"{wire}\""));
        let decoded: ErrorCode = serde_json::from_str(&json).expect("deserialize ErrorCode");
        assert_eq!(decoded, code);
    }
}

fn sample_snapshot() -> StateSnapshot {
    StateSnapshot {
        server_now_ms: 1_735_460_000_000,
        session_id: "01941234-5678-7abc-8def-0123456789ab".to_owned(),
        session_status: SessionStatus::Active,
        expires_at_ms: Some(1_735_474_400_000),
        public_host: "gw.portgate.example.com".to_owned(),
        pending_approval: Some(PendingApprovalSummary {
            approval_id: "01941234-5678-7abc-8def-999999999999".to_owned(),
            request_type: ApprovalType::MappingDelta,
            created_at_ms: 1_735_459_999_000,
        }),
        mappings: vec![MappingSnapshot {
            mapping_id: "01941234-5678-7abc-8def-111111111111".to_owned(),
            local_rule_id: "plc-ssh".to_owned(),
            mapping_slot: 7,
            protocol: MappingProtocol::Tcp,
            target_ip: "192.168.10.20".to_owned(),
            target_port: 22,
            remark: "PLC SSH".to_owned(),
            public_port: Some(20105),
            status: MappingStatus::Listening,
            target_health: TargetHealth::Ok,
            active_conns: 3,
            bytes_in: 1024 * 64,
            bytes_out: 1024 * 128,
            decision_note: Some("approved for maintenance".to_owned()),
        }],
    }
}

#[test]
fn all_fourteen_control_messages_cbor_integer_key_roundtrip() {
    assert_eq!(ALPN_TUNNEL, b"portgate-tunnel/1");
    assert_eq!(PROTOCOL_VERSION, 1);
    assert_eq!(FRAME_HEADER_LEN, 10);
    assert_eq!(MAX_CONTROL_PAYLOAD_LEN, 1_048_576);

    let snapshot = sample_snapshot();
    let quota = IdentityQuota {
        max_mappings_per_session: 10,
        allowed_protocols: AllowedProtocols::Both,
        max_single_duration_sec: 28_800,
        max_total_duration_sec: 86_400,
        bandwidth_limit_kbps: 20_480,
    };

    let cases: Vec<(u32, ControlMessage)> = vec![
        (
            1,
            ControlMessage::HelloReq(HelloReq {
                identity_id: "id-1".to_owned(),
                secret: "super-secret-token".to_owned(),
                instance_id: "inst-1".to_owned(),
                session_remark: Some("Factory Line 2".to_owned()),
                hostname: "ipc-02".to_owned(),
                platform: Platform::Linux,
                arch: Arch::Amd64,
                client_version: "0.1.0".to_owned(),
            }),
        ),
        (
            1,
            ControlMessage::HelloResp(HelloResp {
                accepted: true,
                error_code: None,
                error_msg: None,
                session_id: Some("sess-1".to_owned()),
                resumed: true,
                approval_mode: Some(ApprovalMode::Manual),
                quota: Some(quota),
                server_now_ms: 1_735_460_000_000,
                snapshot: Some(snapshot.clone()),
            }),
        ),
        (
            2,
            ControlMessage::SyncMappingsReq(SyncMappingsReq {
                session_remark: Some("Line 2 updated".to_owned()),
                requested_duration_sec: Some(14_400),
                mappings: vec![
                    MappingRuleInput {
                        local_rule_id: "plc-ssh".to_owned(),
                        protocol: MappingProtocol::Tcp,
                        target_ip: "192.168.10.20".to_owned(),
                        target_port: 22,
                        remark: Some("SSH".to_owned()),
                    },
                    MappingRuleInput {
                        local_rule_id: "dns-udp".to_owned(),
                        protocol: MappingProtocol::Udp,
                        target_ip: "fd00::53".to_owned(),
                        target_port: 53,
                        remark: None,
                    },
                ],
            }),
        ),
        (
            2,
            ControlMessage::SyncMappingsResp(SyncMappingsResp {
                result: SyncMappingsResult::PendingApproval,
                approval_id: Some("appr-1".to_owned()),
                error_code: None,
                error_msg: None,
                snapshot: Some(snapshot.clone()),
            }),
        ),
        (
            3,
            ControlMessage::RenewSessionReq(RenewSessionReq {
                extend_duration_sec: 7200,
                reason: Some("Need 2 more hours for PLC debug".to_owned()),
            }),
        ),
        (
            3,
            ControlMessage::RenewSessionResp(RenewSessionResp {
                result: RenewSessionResult::Approved,
                approval_id: None,
                new_expires_at_ms: Some(1_735_481_600_000),
                error_code: None,
                error_msg: None,
                snapshot: Some(snapshot.clone()),
            }),
        ),
        (0, ControlMessage::StateSnapshotPush(snapshot)),
        (
            0,
            ControlMessage::SessionTerminatePush(SessionTerminatePush {
                reason_code: TerminateReason::ServerShutdown,
                message: "Server maintenance restart".to_owned(),
                allow_reconnect: true,
            }),
        ),
        (4, ControlMessage::Ping(Ping { client_ts_ms: 42_000 })),
        (
            4,
            ControlMessage::Pong(Pong {
                echo_client_ts_ms: 42_000,
                server_now_ms: 1_735_460_000_123,
            }),
        ),
        (
            5,
            ControlMessage::TargetHealthReport(TargetHealthReport {
                mapping_id: "map-1".to_owned(),
                health: TargetHealth::Unreachable,
                error_msg: Some("connection refused".to_owned()),
            }),
        ),
        (
            6,
            ControlMessage::GracefulCloseReq(GracefulCloseReq {
                reason: Some("user clicked disconnect".to_owned()),
            }),
        ),
        (
            6,
            ControlMessage::GracefulCloseAck(GracefulCloseAck {
                released_ports_count: 4,
            }),
        ),
        (
            7,
            ControlMessage::ProtocolError(ProtocolError {
                error_code: ErrorCode::ProtocolVersionUnsupported,
                message: "upgrade client".to_owned(),
            }),
        ),
    ];

    assert_eq!(cases.len(), ControlMessageType::ALL.len());

    for (idx, (req_id, msg)) in cases.into_iter().enumerate() {
        let expected_type = ControlMessageType::ALL[idx];
        assert_eq!(msg.message_type(), expected_type);

        // Verify compact integer keys are actually written in CBOR map (not string keys).
        let payload = msg.encode_cbor_payload().expect("encode cbor");
        let raw_cbor: Value = ciborium::from_reader(payload.as_slice()).expect("parse raw cbor");
        match raw_cbor {
            Value::Map(ref pairs) => {
                assert!(!pairs.is_empty());
                for (k, _) in pairs {
                    assert!(
                        matches!(k, Value::Integer(_)),
                        "expected integer CBOR key in {:?}, got {:?}",
                        expected_type,
                        k
                    );
                }
            }
            other => panic!("expected CBOR map for {:?}, got {:?}", expected_type, other),
        }

        // Full framed round-trip.
        let frame = ControlFrame::new(req_id, msg.clone());
        let encoded = frame.to_bytes().expect("encode frame");
        assert_eq!(encoded[0], PROTOCOL_VERSION);
        assert_eq!(encoded[1], expected_type.as_u8());
        let decoded = ControlFrame::decode(&encoded).expect("decode frame");
        assert_eq!(decoded, frame);
    }
}

#[test]
fn control_cbor_ignores_unknown_keys_for_forward_compatibility() {
    // Construct a Pong payload with keys 1, 2 plus future unknown integer key 99 and string key "extra".
    let cbor_val = Value::Map(vec![
        (Value::Integer(Integer::from(1)), Value::Integer(Integer::from(12345))),
        (Value::Integer(Integer::from(2)), Value::Integer(Integer::from(67890))),
        (Value::Integer(Integer::from(99)), Value::Text("future-field".to_owned())),
        (Value::Text("future_named".to_owned()), Value::Bool(true)),
    ]);
    let mut payload = Vec::new();
    ciborium::into_writer(&cbor_val, &mut payload).expect("encode custom cbor");

    let mut wire = BytesMut::new();
    FrameHeader::new(ControlMessageType::Pong, 42, payload.len() as u32).encode(&mut wire);
    wire.extend_from_slice(&payload);

    let frame = ControlFrame::decode(&wire).expect("decode with unknown keys");
    assert_eq!(frame.request_id, 42);
    assert_eq!(
        frame.message,
        ControlMessage::Pong(Pong {
            echo_client_ts_ms: 12345,
            server_now_ms: 67890,
        })
    );
}

#[tokio::test]
async fn control_frame_async_roundtrip_and_boundary_rejections() {
    // Async round-trip over in-memory duplex stream
    let (mut client_io, mut server_io) = tokio::io::duplex(4096);
    let sent = ControlFrame::new(
        99,
        ControlMessage::Ping(Ping {
            client_ts_ms: 999_999,
        }),
    );
    write_control_frame(&mut client_io, &sent)
        .await
        .expect("write frame");
    drop(client_io);

    let received = read_control_frame_opt(&mut server_io)
        .await
        .expect("read frame")
        .expect("expected frame before EOF");
    assert_eq!(received, sent);
    assert!(
        read_control_frame_opt(&mut server_io)
            .await
            .expect("clean EOF")
            .is_none()
    );

    // 1. Unsupported protocol version
    let mut bad_ver = BytesMut::new();
    bad_ver.put_u8(2); // unsupported version
    bad_ver.put_u8(ControlMessageType::Ping.as_u8());
    bad_ver.put_u32(1);
    bad_ver.put_u32(0);
    assert!(matches!(
        FrameHeader::decode(&bad_ver),
        Err(ProtocolCodecError::UnsupportedVersion(2))
    ));

    // 2. Oversized payload (> 1 MiB) rejected at header level before allocation
    let mut oversized = BytesMut::new();
    oversized.put_u8(PROTOCOL_VERSION);
    oversized.put_u8(ControlMessageType::Ping.as_u8());
    oversized.put_u32(1);
    oversized.put_u32((MAX_CONTROL_PAYLOAD_LEN + 1) as u32);
    assert!(matches!(
        FrameHeader::decode(&oversized),
        Err(ProtocolCodecError::PayloadTooLarge { len, max })
            if len == MAX_CONTROL_PAYLOAD_LEN + 1 && max == MAX_CONTROL_PAYLOAD_LEN
    ));
    let mut cursor = std::io::Cursor::new(oversized.freeze());
    assert!(matches!(
        read_control_frame(&mut cursor).await,
        Err(ProtocolCodecError::PayloadTooLarge { .. })
    ));

    // 3. Unknown message type code
    let mut bad_type = BytesMut::new();
    bad_type.put_u8(PROTOCOL_VERSION);
    bad_type.put_u8(0x0F);
    bad_type.put_u32(1);
    bad_type.put_u32(0);
    assert!(matches!(
        FrameHeader::decode(&bad_type),
        Err(ProtocolCodecError::UnknownMessageType(0x0F))
    ));

    // 4. Truncated header and truncated payload
    let partial_header = vec![PROTOCOL_VERSION, 0x09, 0x00, 0x01];
    assert!(matches!(
        ControlFrame::decode(&partial_header),
        Err(ProtocolCodecError::TruncatedFrame)
    ));
    let mut cursor = std::io::Cursor::new(partial_header);
    assert!(matches!(
        read_control_frame_opt(&mut cursor).await,
        Err(ProtocolCodecError::TruncatedFrame)
    ));

    let valid_bytes = sent.to_bytes().expect("encode");
    let truncated_payload = &valid_bytes[..valid_bytes.len() - 2];
    assert!(matches!(
        ControlFrame::decode(truncated_payload),
        Err(ProtocolCodecError::TruncatedFrame)
    ));
    let mut cursor = std::io::Cursor::new(truncated_payload.to_vec());
    assert!(matches!(
        read_control_frame(&mut cursor).await,
        Err(ProtocolCodecError::TruncatedFrame)
    ));
}

#[tokio::test]
async fn tcp_open_header_ipv4_ipv6_and_ack_roundtrip_and_errors() {
    let v4 = TcpOpenHeader::new(42, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 54321);
    let v4_bytes = v4.to_bytes();
    assert_eq!(v4_bytes.len(), TCP_OPEN_HEADER_IPV4_LEN);
    assert_eq!(v4_bytes[0], TCP_STREAM_KIND);
    assert_eq!(v4_bytes[1], DATA_STREAM_VERSION);
    assert_eq!(v4_bytes[4], ADDR_FAMILY_IPV4);
    let (decoded_v4, consumed_v4) = TcpOpenHeader::decode_prefix(&v4_bytes).expect("decode v4");
    assert_eq!(decoded_v4, v4);
    assert_eq!(consumed_v4, TCP_OPEN_HEADER_IPV4_LEN);

    let v6 = TcpOpenHeader::new(
        65535,
        IpAddr::V6("2001:db8::cafe:1".parse::<Ipv6Addr>().expect("v6")),
        443,
    );
    let v6_bytes = v6.to_bytes();
    assert_eq!(v6_bytes.len(), TCP_OPEN_HEADER_IPV6_LEN);
    assert_eq!(v6_bytes[4], ADDR_FAMILY_IPV6);
    let (decoded_v6, consumed_v6) = TcpOpenHeader::decode_prefix(&v6_bytes).expect("decode v6");
    assert_eq!(decoded_v6, v6);
    assert_eq!(consumed_v6, TCP_OPEN_HEADER_IPV6_LEN);

    // Async round-trip of header + ack
    let (mut w, mut r) = tokio::io::duplex(256);
    v6.write_async(&mut w).await.expect("write v6");
    TcpOpenAck::Ok.write_async(&mut w).await.expect("write ok ack");
    TcpOpenAck::TargetUnreachable
        .write_async(&mut w)
        .await
        .expect("write unreachable ack");
    TcpOpenAck::InvalidMapping
        .write_async(&mut w)
        .await
        .expect("write invalid ack");
    drop(w);

    assert_eq!(TcpOpenHeader::read_async(&mut r).await.expect("read v6"), v6);
    assert_eq!(TcpOpenAck::read_async(&mut r).await.expect("ok"), TcpOpenAck::Ok);
    assert_eq!(
        TcpOpenAck::read_async(&mut r).await.expect("unreachable"),
        TcpOpenAck::TargetUnreachable
    );
    assert_eq!(
        TcpOpenAck::read_async(&mut r).await.expect("invalid"),
        TcpOpenAck::InvalidMapping
    );

    // Invalid stream kind, version, address family, and ack code
    let mut bad = v4_bytes.to_vec();
    bad[0] = 0x99;
    assert!(matches!(
        TcpOpenHeader::decode_prefix(&bad),
        Err(ProtocolCodecError::InvalidStreamKind(0x99))
    ));
    let mut bad = v4_bytes.to_vec();
    bad[1] = 0x02;
    assert!(matches!(
        TcpOpenHeader::decode_prefix(&bad),
        Err(ProtocolCodecError::UnsupportedVersion(0x02))
    ));
    let mut bad = v4_bytes.to_vec();
    bad[4] = 0x05;
    assert!(matches!(
        TcpOpenHeader::decode_prefix(&bad),
        Err(ProtocolCodecError::InvalidAddressFamily(0x05))
    ));
    assert!(matches!(
        TcpOpenAck::from_byte(0x03),
        Err(ProtocolCodecError::InvalidTcpOpenAck(0x03))
    ));
}

#[tokio::test]
async fn udp_datagram_frame_boundaries_zero_1350_and_1351_rejected() {
    assert_eq!(UDP_FRAME_HEADER_LEN, 8);
    assert_eq!(MAX_UDP_PAYLOAD_LEN, 1350);

    // 0-byte payload allowed
    let empty = UdpDatagramFrame::new(1, 100, Bytes::new()).expect("0-byte payload");
    let empty_wire = empty.to_bytes().expect("encode 0-byte");
    assert_eq!(empty_wire.len(), 8);
    assert_eq!(UdpDatagramFrame::decode(&empty_wire).expect("decode 0-byte"), empty);

    // Exact 1350-byte max payload allowed
    let max_payload = Bytes::from(vec![0xAB; 1350]);
    let max_frame = UdpDatagramFrame::new(65535, u32::MAX, max_payload).expect("1350-byte payload");
    let max_wire = max_frame.to_bytes().expect("encode 1350-byte");
    assert_eq!(max_wire.len(), 8 + 1350);
    assert_eq!(UdpDatagramFrame::decode(&max_wire).expect("decode 1350-byte"), max_frame);

    // Async round-trip of both frames
    let (mut w, mut r) = tokio::io::duplex(4096);
    empty.write_async(&mut w).await.expect("write empty");
    max_frame.write_async(&mut w).await.expect("write max");
    drop(w);
    assert_eq!(
        UdpDatagramFrame::read_async_opt(&mut r).await.expect("read 1"),
        Some(empty)
    );
    assert_eq!(
        UdpDatagramFrame::read_async_opt(&mut r).await.expect("read 2"),
        Some(max_frame)
    );
    assert_eq!(
        UdpDatagramFrame::read_async_opt(&mut r).await.expect("eof"),
        None
    );

    // 1351-byte payload rejected on construction, encode, sync decode, and async decode
    let too_big = Bytes::from(vec![0xCD; 1351]);
    assert!(matches!(
        UdpDatagramFrame::new(1, 1, too_big.clone()),
        Err(ProtocolCodecError::UdpPayloadTooLarge { len: 1351, max: 1350 })
    ));
    let manual_too_big = UdpDatagramFrame {
        mapping_slot: 1,
        virtual_flow_id: 1,
        payload: too_big,
    };
    assert!(matches!(
        manual_too_big.to_bytes(),
        Err(ProtocolCodecError::UdpPayloadTooLarge { len: 1351, max: 1350 })
    ));

    let mut crafted = BytesMut::with_capacity(8 + 1351);
    crafted.put_u16(1);
    crafted.put_u32(1);
    crafted.put_u16(1351);
    crafted.extend_from_slice(&vec![0u8; 1351]);
    assert!(matches!(
        UdpDatagramFrame::decode(&crafted),
        Err(ProtocolCodecError::UdpPayloadTooLarge { len: 1351, max: 1350 })
    ));
    let mut cursor = std::io::Cursor::new(crafted.freeze());
    assert!(matches!(
        UdpDatagramFrame::read_async(&mut cursor).await,
        Err(ProtocolCodecError::UdpPayloadTooLarge { len: 1351, max: 1350 })
    ));
}

#[test]
fn validation_rejects_domain_ips_zero_ports_and_length_violations() {
    // Valid IPv4 & IPv6 literals
    assert!(validate_target_ip("192.168.1.50").is_ok());
    assert!(validate_target_ip("127.0.0.1").is_ok());
    assert!(validate_target_ip("::1").is_ok());
    assert!(validate_target_ip("fe80::1").is_ok());

    // Reject domains, hostnames, ports, brackets, whitespace, zone IDs
    for bad_ip in [
        "",
        "localhost",
        "plc.internal.local",
        "example.com",
        "192.168.1.50:22",
        "[::1]",
        " 192.168.1.50",
        "192.168.1.50 ",
        "fe80::1%en0",
    ] {
        assert!(
            validate_target_ip(bad_ip).is_err(),
            "expected validate_target_ip({bad_ip:?}) to fail"
        );
    }

    // Port boundaries
    assert!(validate_port(0).is_err());
    assert_eq!(validate_port(1).expect("port 1"), 1);
    assert_eq!(validate_port(65535).expect("port 65535"), 65535);

    // CIDR normalization & rejection
    assert_eq!(
        normalize_cidr("203.0.113.42/24").expect("normalize v4"),
        "203.0.113.0/24"
    );
    assert_eq!(
        normalize_cidr("2001:db8::1/64").expect("normalize v6"),
        "2001:db8::/64"
    );
    let err = validate_cidr("203.0.113.42").expect_err("bare IP is not CIDR");
    assert_eq!(err.error_code(), ErrorCode::CidrInvalid);
    assert!(validate_cidr("example.com/24").is_err());

    // String length limits
    assert!(validate_identity_name("").is_err());
    assert!(validate_identity_name("   ").is_err());
    assert!(validate_identity_name(&"a".repeat(64)).is_ok());
    assert!(validate_identity_name(&"a".repeat(65)).is_err());

    assert!(validate_group_tag("").is_ok());
    assert!(validate_group_tag(&"g".repeat(32)).is_ok());
    assert!(validate_group_tag(&"g".repeat(33)).is_err());

    assert!(validate_remark("").is_ok());
    assert!(validate_remark(&"r".repeat(255)).is_ok());
    assert!(validate_remark(&"r".repeat(256)).is_err());

    assert!(validate_session_remark(&"s".repeat(128)).is_ok());
    assert!(validate_session_remark(&"s".repeat(129)).is_err());

    assert!(validate_local_rule_id("").is_err());
    assert!(validate_local_rule_id("rule with space").is_err());
    assert!(validate_local_rule_id(&"k".repeat(64)).is_ok());
    assert!(validate_local_rule_id(&"k".repeat(65)).is_err());

    // BootstrapConfig validation
    let valid_cfg = BootstrapConfig {
        schema_version: 1,
        server_host: "gw.portgate.example.com".to_owned(),
        server_port: 443,
        enable_quic: true,
        server_cert_sha256: Some("a".repeat(64)),
        identity_id: "01941234-5678-7abc-8def-0123456789ab".to_owned(),
        identity_name: "A厂交付组-张三".to_owned(),
        identity_secret: "secret_base64_value".to_owned(),
    };
    assert!(valid_cfg.validate().is_ok());
    assert_eq!(valid_cfg.server_addr(), "gw.portgate.example.com:443");

    let mut bad_cfg = valid_cfg.clone();
    bad_cfg.schema_version = 2;
    assert!(bad_cfg.validate().is_err());

    let mut bad_cfg = valid_cfg.clone();
    bad_cfg.server_port = 0;
    assert!(bad_cfg.validate().is_err());

    let mut bad_cfg = valid_cfg.clone();
    bad_cfg.server_cert_sha256 = Some("not-a-sha256".to_owned());
    assert!(bad_cfg.validate().is_err());

    // MappingRuleInput validation
    let good_rule = MappingRuleInput {
        local_rule_id: "ssh-1".to_owned(),
        protocol: MappingProtocol::Tcp,
        target_ip: "10.0.0.5".to_owned(),
        target_port: 22,
        remark: Some("Bastion".to_owned()),
    };
    assert!(validate_mapping_rule_input(&good_rule).is_ok());

    let bad_rule = MappingRuleInput {
        local_rule_id: "ssh-1".to_owned(),
        protocol: MappingProtocol::Tcp,
        target_ip: "bastion.internal".to_owned(),
        target_port: 0,
        remark: None,
    };
    assert!(validate_mapping_rule_input(&bad_rule).is_err());
}

#[test]
fn ipc_and_rest_envelopes_and_client_snapshot_serialize_cleanly() {
    let req = IpcRequest::status();
    let req_json = serde_json::to_string(&req).expect("serialize ipc status");
    assert_eq!(req_json, r#"{"cmd":"status","params":{}}"#);
    assert_eq!(
        serde_json::from_str::<IpcRequest>(&req_json).expect("deserialize ipc status"),
        req
    );
    // Also accept omitted or null params for optional-param IPC commands
    assert_eq!(
        serde_json::from_str::<IpcRequest>(r#"{"cmd":"status"}"#).expect("omitted params"),
        req
    );
    assert_eq!(
        serde_json::from_str::<IpcRequest>(r#"{"cmd":"reload","params":null}"#)
            .expect("null params"),
        IpcRequest::Reload(IpcReloadParams::default())
    );
    assert_eq!(
        serde_json::from_str::<IpcRequest>(r#"{"cmd":"probe"}"#).expect("omitted probe params"),
        IpcRequest::Probe(IpcProbeParams::default())
    );

    // Verify rejected/minimal optional control messages round-trip cleanly (including empty CBOR map)
    let minimal_cases = vec![
        ControlFrame::new(
            10,
            ControlMessage::HelloResp(HelloResp {
                accepted: false,
                error_code: Some(ErrorCode::IdentityDisabled),
                error_msg: Some("disabled".to_owned()),
                session_id: None,
                resumed: false,
                approval_mode: None,
                quota: None,
                server_now_ms: 1_735_460_000_000,
                snapshot: None,
            }),
        ),
        ControlFrame::new(
            11,
            ControlMessage::SyncMappingsReq(SyncMappingsReq {
                session_remark: None,
                requested_duration_sec: None,
                mappings: vec![],
            }),
        ),
        ControlFrame::new(
            12,
            ControlMessage::SyncMappingsResp(SyncMappingsResp {
                result: SyncMappingsResult::Rejected,
                approval_id: None,
                error_code: Some(ErrorCode::QuotaMaxMappingsExceeded),
                error_msg: Some("too many mappings".to_owned()),
                snapshot: None,
            }),
        ),
        ControlFrame::new(
            13,
            ControlMessage::RenewSessionResp(RenewSessionResp {
                result: RenewSessionResult::Rejected,
                approval_id: None,
                new_expires_at_ms: None,
                error_code: Some(ErrorCode::QuotaDurationExceeded),
                error_msg: Some("exceeds total limit".to_owned()),
                snapshot: None,
            }),
        ),
        ControlFrame::new(
            14,
            ControlMessage::GracefulCloseReq(GracefulCloseReq { reason: None }),
        ),
    ];
    for frame in minimal_cases {
        let bytes = frame.to_bytes().expect("encode minimal frame");
        let decoded = ControlFrame::decode(&bytes).expect("decode minimal frame");
        assert_eq!(decoded, frame);
    }

    let renew_req = IpcRequest::Renew(IpcRenewParams {
        extend_duration_sec: 3600,
        reason: Some("extend".to_owned()),
    });
    let renew_json = serde_json::to_string(&renew_req).expect("serialize renew");
    assert_eq!(
        serde_json::from_str::<IpcRequest>(&renew_json).expect("deserialize renew"),
        renew_req
    );

    let resp = IpcResponse::<ClientStateSnapshot>::ok(ClientStateSnapshot::default());
    let resp_json = serde_json::to_string(&resp).expect("serialize ipc response");
    let decoded: IpcResponse<ClientStateSnapshot> =
        serde_json::from_str(&resp_json).expect("deserialize ipc response");
    assert!(decoded.ok);
    assert!(decoded.data.is_some());

    let api_resp = ApiResponse::new(Paginated::new(vec!["a", "b"], 2, 1, 20), "trace-123");
    let api_json = serde_json::to_string(&api_resp).expect("serialize api response");
    assert!(api_json.contains("\"trace_id\":\"trace-123\""));

    let api_err = ApiErrorBody::from_code(ErrorCode::PortPoolExhausted, "trace-456");
    let err_json = serde_json::to_string(&api_err).expect("serialize api error");
    assert!(err_json.contains("\"code\":\"PORT_POOL_EXHAUSTED\""));

    let pq = PaginationQuery {
        page: Some(0),
        page_size: Some(500),
        keyword: None,
    };
    assert_eq!(pq.normalized(), (1, 100, 0));
}
