//! Control plane binary framing (10-byte big-endian header) and compact integer-key
//! CBOR codecs for all 14 control messages (`docs/api-and-protocol.md` §§2.2–2.3).

use std::io::ErrorKind;
use std::str::FromStr;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use ciborium::value::{Integer, Value};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::enums::{
    AllowedProtocols, ApprovalMode, ApprovalType, Arch, MappingProtocol, MappingStatus, Platform,
    RenewSessionResult, SessionStatus, SyncMappingsResult, TargetHealth, TerminateReason,
};
use crate::error::{ErrorCode, ProtocolCodecError};
use crate::models::{
    IdentityQuota, MappingRuleInput, MappingSnapshot, PendingApprovalSummary, StateSnapshot,
};

/// TLS / QUIC ALPN identifier for the PortGate tunnel protocol.
pub const ALPN_TUNNEL: &[u8] = b"portgate-tunnel/1";

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u8 = 1;

/// Fixed binary header length in bytes: `version(1) | msg_type(1) | request_id(4) | payload_len(4)`.
pub const FRAME_HEADER_LEN: usize = 10;

/// Maximum permitted control frame CBOR payload size (1 MiB).
pub const MAX_CONTROL_PAYLOAD_LEN: usize = 1_048_576;

/// Control message type discriminant (`0x01`–`0x0E`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ControlMessageType {
    HelloReq = 0x01,
    HelloResp = 0x02,
    SyncMappingsReq = 0x03,
    SyncMappingsResp = 0x04,
    RenewSessionReq = 0x05,
    RenewSessionResp = 0x06,
    StateSnapshotPush = 0x07,
    SessionTerminatePush = 0x08,
    Ping = 0x09,
    Pong = 0x0A,
    TargetHealthReport = 0x0B,
    GracefulCloseReq = 0x0C,
    GracefulCloseAck = 0x0D,
    ProtocolError = 0x0E,
}

impl ControlMessageType {
    pub const ALL: &'static [Self] = &[
        Self::HelloReq,
        Self::HelloResp,
        Self::SyncMappingsReq,
        Self::SyncMappingsResp,
        Self::RenewSessionReq,
        Self::RenewSessionResp,
        Self::StateSnapshotPush,
        Self::SessionTerminatePush,
        Self::Ping,
        Self::Pong,
        Self::TargetHealthReport,
        Self::GracefulCloseReq,
        Self::GracefulCloseAck,
        Self::ProtocolError,
    ];

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl TryFrom<u8> for ControlMessageType {
    type Error = ProtocolCodecError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::HelloReq),
            0x02 => Ok(Self::HelloResp),
            0x03 => Ok(Self::SyncMappingsReq),
            0x04 => Ok(Self::SyncMappingsResp),
            0x05 => Ok(Self::RenewSessionReq),
            0x06 => Ok(Self::RenewSessionResp),
            0x07 => Ok(Self::StateSnapshotPush),
            0x08 => Ok(Self::SessionTerminatePush),
            0x09 => Ok(Self::Ping),
            0x0A => Ok(Self::Pong),
            0x0B => Ok(Self::TargetHealthReport),
            0x0C => Ok(Self::GracefulCloseReq),
            0x0D => Ok(Self::GracefulCloseAck),
            0x0E => Ok(Self::ProtocolError),
            other => Err(ProtocolCodecError::UnknownMessageType(other)),
        }
    }
}

/// Decoded 10-byte control frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    pub version: u8,
    pub msg_type: ControlMessageType,
    pub request_id: u32,
    pub payload_len: u32,
}

impl FrameHeader {
    pub fn new(msg_type: ControlMessageType, request_id: u32, payload_len: u32) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            msg_type,
            request_id,
            payload_len,
        }
    }

    /// Encodes the 10-byte big-endian frame header into `buf`.
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.put_u8(self.version);
        buf.put_u8(self.msg_type.as_u8());
        buf.put_u32(self.request_id);
        buf.put_u32(self.payload_len);
    }

    /// Decodes and validates a 10-byte big-endian frame header.
    ///
    /// Validation order: frame length -> protocol version -> payload size limit -> message type.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolCodecError> {
        if bytes.len() < FRAME_HEADER_LEN {
            return Err(ProtocolCodecError::TruncatedFrame);
        }
        let mut cursor = bytes;
        let version = cursor.get_u8();
        let raw_type = cursor.get_u8();
        let request_id = cursor.get_u32();
        let payload_len = cursor.get_u32();

        if version != PROTOCOL_VERSION {
            return Err(ProtocolCodecError::UnsupportedVersion(version));
        }
        if (payload_len as usize) > MAX_CONTROL_PAYLOAD_LEN {
            return Err(ProtocolCodecError::PayloadTooLarge {
                len: payload_len as usize,
                max: MAX_CONTROL_PAYLOAD_LEN,
            });
        }
        let msg_type = ControlMessageType::try_from(raw_type)?;

        Ok(Self {
            version,
            msg_type,
            request_id,
            payload_len,
        })
    }
}

// ============================================================================
// 14 Control Message Structs (Spec §2.3)
// ============================================================================

/// `0x01 HelloReq` (Client -> Server).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloReq {
    pub identity_id: String,
    pub secret: String,
    pub instance_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_remark: Option<String>,
    pub hostname: String,
    pub platform: Platform,
    pub arch: Arch,
    pub client_version: String,
}

/// `0x02 HelloResp` (Server -> Client).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloResp {
    pub accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_msg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default)]
    pub resumed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_mode: Option<ApprovalMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota: Option<IdentityQuota>,
    pub server_now_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<StateSnapshot>,
}

/// `0x03 SyncMappingsReq` (Client -> Server).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncMappingsReq {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_remark: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_duration_sec: Option<u64>,
    #[serde(default)]
    pub mappings: Vec<MappingRuleInput>,
}

/// `0x04 SyncMappingsResp` (Server -> Client).
///
/// Compact CBOR integer keys: `1: result`, `2: approval_id`, `3: error_code`,
/// `4: error_msg`, `5: snapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncMappingsResp {
    pub result: SyncMappingsResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_msg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<StateSnapshot>,
}

/// `0x05 RenewSessionReq` (Client -> Server).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewSessionReq {
    pub extend_duration_sec: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `0x06 RenewSessionResp` (Server -> Client).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewSessionResp {
    pub result: RenewSessionResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<ErrorCode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_msg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<StateSnapshot>,
}

/// `0x08 SessionTerminatePush` (Server -> Client).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTerminatePush {
    pub reason_code: TerminateReason,
    pub message: String,
    pub allow_reconnect: bool,
}

/// `0x09 Ping` (Client -> Server).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ping {
    pub client_ts_ms: u64,
}

/// `0x0A Pong` (Server -> Client).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pong {
    pub echo_client_ts_ms: u64,
    pub server_now_ms: u64,
}

/// `0x0B TargetHealthReport` (Client -> Server).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetHealthReport {
    pub mapping_id: String,
    pub health: TargetHealth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_msg: Option<String>,
}

/// `0x0C GracefulCloseReq` (Client -> Server).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GracefulCloseReq {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `0x0D GracefulCloseAck` (Server -> Client).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GracefulCloseAck {
    pub released_ports_count: u32,
}

/// `0x0E ProtocolError` (Bidirectional).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolError {
    pub error_code: ErrorCode,
    pub message: String,
}

/// Complete union of all 14 control plane messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMessage {
    HelloReq(HelloReq),
    HelloResp(HelloResp),
    SyncMappingsReq(SyncMappingsReq),
    SyncMappingsResp(SyncMappingsResp),
    RenewSessionReq(RenewSessionReq),
    RenewSessionResp(RenewSessionResp),
    StateSnapshotPush(StateSnapshot),
    SessionTerminatePush(SessionTerminatePush),
    Ping(Ping),
    Pong(Pong),
    TargetHealthReport(TargetHealthReport),
    GracefulCloseReq(GracefulCloseReq),
    GracefulCloseAck(GracefulCloseAck),
    ProtocolError(ProtocolError),
}

impl ControlMessage {
    /// Returns the wire discriminant for this message variant.
    pub const fn message_type(&self) -> ControlMessageType {
        match self {
            Self::HelloReq(_) => ControlMessageType::HelloReq,
            Self::HelloResp(_) => ControlMessageType::HelloResp,
            Self::SyncMappingsReq(_) => ControlMessageType::SyncMappingsReq,
            Self::SyncMappingsResp(_) => ControlMessageType::SyncMappingsResp,
            Self::RenewSessionReq(_) => ControlMessageType::RenewSessionReq,
            Self::RenewSessionResp(_) => ControlMessageType::RenewSessionResp,
            Self::StateSnapshotPush(_) => ControlMessageType::StateSnapshotPush,
            Self::SessionTerminatePush(_) => ControlMessageType::SessionTerminatePush,
            Self::Ping(_) => ControlMessageType::Ping,
            Self::Pong(_) => ControlMessageType::Pong,
            Self::TargetHealthReport(_) => ControlMessageType::TargetHealthReport,
            Self::GracefulCloseReq(_) => ControlMessageType::GracefulCloseReq,
            Self::GracefulCloseAck(_) => ControlMessageType::GracefulCloseAck,
            Self::ProtocolError(_) => ControlMessageType::ProtocolError,
        }
    }

    /// Encodes only the compact integer-key CBOR payload bytes.
    pub fn encode_cbor_payload(&self) -> Result<Vec<u8>, ProtocolCodecError> {
        let value = self.to_cbor_value();
        let mut out = Vec::new();
        ciborium::into_writer(&value, &mut out)
            .map_err(|e| ProtocolCodecError::CborEncode(e.to_string()))?;
        if out.len() > MAX_CONTROL_PAYLOAD_LEN {
            return Err(ProtocolCodecError::PayloadTooLarge {
                len: out.len(),
                max: MAX_CONTROL_PAYLOAD_LEN,
            });
        }
        Ok(out)
    }

    /// Decodes a compact integer-key CBOR payload for the specified message type.
    ///
    /// Unknown keys are silently ignored for forward compatibility.
    pub fn decode_cbor_payload(
        msg_type: ControlMessageType,
        payload: &[u8],
    ) -> Result<Self, ProtocolCodecError> {
        if payload.len() > MAX_CONTROL_PAYLOAD_LEN {
            return Err(ProtocolCodecError::PayloadTooLarge {
                len: payload.len(),
                max: MAX_CONTROL_PAYLOAD_LEN,
            });
        }
        let value: Value = ciborium::from_reader(payload)
            .map_err(|e| ProtocolCodecError::CborDecode(e.to_string()))?;
        Self::from_cbor_value(msg_type, &value)
    }

    fn to_cbor_value(&self) -> Value {
        match self {
            Self::HelloReq(m) => encode_hello_req(m),
            Self::HelloResp(m) => encode_hello_resp(m),
            Self::SyncMappingsReq(m) => encode_sync_mappings_req(m),
            Self::SyncMappingsResp(m) => encode_sync_mappings_resp(m),
            Self::RenewSessionReq(m) => encode_renew_session_req(m),
            Self::RenewSessionResp(m) => encode_renew_session_resp(m),
            Self::StateSnapshotPush(m) => encode_state_snapshot(m),
            Self::SessionTerminatePush(m) => encode_session_terminate_push(m),
            Self::Ping(m) => encode_ping(m),
            Self::Pong(m) => encode_pong(m),
            Self::TargetHealthReport(m) => encode_target_health_report(m),
            Self::GracefulCloseReq(m) => encode_graceful_close_req(m),
            Self::GracefulCloseAck(m) => encode_graceful_close_ack(m),
            Self::ProtocolError(m) => encode_protocol_error(m),
        }
    }

    fn from_cbor_value(
        msg_type: ControlMessageType,
        value: &Value,
    ) -> Result<Self, ProtocolCodecError> {
        match msg_type {
            ControlMessageType::HelloReq => Ok(Self::HelloReq(decode_hello_req(value)?)),
            ControlMessageType::HelloResp => Ok(Self::HelloResp(decode_hello_resp(value)?)),
            ControlMessageType::SyncMappingsReq => {
                Ok(Self::SyncMappingsReq(decode_sync_mappings_req(value)?))
            }
            ControlMessageType::SyncMappingsResp => {
                Ok(Self::SyncMappingsResp(decode_sync_mappings_resp(value)?))
            }
            ControlMessageType::RenewSessionReq => {
                Ok(Self::RenewSessionReq(decode_renew_session_req(value)?))
            }
            ControlMessageType::RenewSessionResp => {
                Ok(Self::RenewSessionResp(decode_renew_session_resp(value)?))
            }
            ControlMessageType::StateSnapshotPush => {
                Ok(Self::StateSnapshotPush(decode_state_snapshot(value)?))
            }
            ControlMessageType::SessionTerminatePush => Ok(Self::SessionTerminatePush(
                decode_session_terminate_push(value)?,
            )),
            ControlMessageType::Ping => Ok(Self::Ping(decode_ping(value)?)),
            ControlMessageType::Pong => Ok(Self::Pong(decode_pong(value)?)),
            ControlMessageType::TargetHealthReport => Ok(Self::TargetHealthReport(
                decode_target_health_report(value)?,
            )),
            ControlMessageType::GracefulCloseReq => {
                Ok(Self::GracefulCloseReq(decode_graceful_close_req(value)?))
            }
            ControlMessageType::GracefulCloseAck => {
                Ok(Self::GracefulCloseAck(decode_graceful_close_ack(value)?))
            }
            ControlMessageType::ProtocolError => {
                Ok(Self::ProtocolError(decode_protocol_error(value)?))
            }
        }
    }
}

/// Framed control message carrying its `request_id` correlation field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlFrame {
    pub request_id: u32,
    pub message: ControlMessage,
}

impl ControlFrame {
    pub fn new(request_id: u32, message: ControlMessage) -> Self {
        Self {
            request_id,
            message,
        }
    }

    /// Creates a server-initiated push frame with `request_id = 0`.
    pub fn push(message: ControlMessage) -> Self {
        Self {
            request_id: 0,
            message,
        }
    }

    /// Encodes this frame (10-byte header + CBOR payload) into `buf`.
    pub fn encode(&self, buf: &mut BytesMut) -> Result<(), ProtocolCodecError> {
        let payload = self.message.encode_cbor_payload()?;
        let header = FrameHeader::new(
            self.message.message_type(),
            self.request_id,
            payload.len() as u32,
        );
        buf.reserve(FRAME_HEADER_LEN + payload.len());
        header.encode(buf);
        buf.extend_from_slice(&payload);
        Ok(())
    }

    /// Encodes this frame into a standalone [`Bytes`] buffer.
    pub fn to_bytes(&self) -> Result<Bytes, ProtocolCodecError> {
        let mut buf = BytesMut::new();
        self.encode(&mut buf)?;
        Ok(buf.freeze())
    }

    /// Decodes a single frame from the start of `bytes`, returning the frame and total consumed byte count.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, usize), ProtocolCodecError> {
        let header = FrameHeader::decode(bytes)?;
        let total_len = FRAME_HEADER_LEN + (header.payload_len as usize);
        if bytes.len() < total_len {
            return Err(ProtocolCodecError::TruncatedFrame);
        }
        let payload = &bytes[FRAME_HEADER_LEN..total_len];
        let message = ControlMessage::decode_cbor_payload(header.msg_type, payload)?;
        Ok((
            Self {
                request_id: header.request_id,
                message,
            },
            total_len,
        ))
    }

    /// Decodes a frame from a complete byte slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolCodecError> {
        let (frame, consumed) = Self::decode_prefix(bytes)?;
        if consumed != bytes.len() {
            return Err(ProtocolCodecError::CborDecode(format!(
                "trailing {} unexpected bytes after control frame",
                bytes.len() - consumed
            )));
        }
        Ok(frame)
    }
}

/// Writes a complete [`ControlFrame`] to an async stream and flushes it.
pub async fn write_control_frame<W>(
    writer: &mut W,
    frame: &ControlFrame,
) -> Result<(), ProtocolCodecError>
where
    W: AsyncWrite + Unpin,
{
    let encoded = frame.to_bytes()?;
    writer.write_all(&encoded).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a single [`ControlFrame`] from an async stream.
///
/// Returns `Err(ProtocolCodecError::TruncatedFrame)` on EOF (both clean and mid-frame).
pub async fn read_control_frame<R>(reader: &mut R) -> Result<ControlFrame, ProtocolCodecError>
where
    R: AsyncRead + Unpin,
{
    match read_control_frame_opt(reader).await? {
        Some(frame) => Ok(frame),
        None => Err(ProtocolCodecError::TruncatedFrame),
    }
}

/// Reads a single [`ControlFrame`] from an async stream, distinguishing clean EOF
/// before any header bytes (`Ok(None)`) from mid-frame truncation (`Err(TruncatedFrame)`).
pub async fn read_control_frame_opt<R>(
    reader: &mut R,
) -> Result<Option<ControlFrame>, ProtocolCodecError>
where
    R: AsyncRead + Unpin,
{
    let mut header_buf = [0u8; FRAME_HEADER_LEN];
    let first_read = reader.read(&mut header_buf[..1]).await?;
    if first_read == 0 {
        return Ok(None);
    }
    read_exact_or_truncated(reader, &mut header_buf[1..]).await?;

    let header = FrameHeader::decode(&header_buf)?;
    let mut payload = vec![0u8; header.payload_len as usize];
    read_exact_or_truncated(reader, &mut payload).await?;

    let message = ControlMessage::decode_cbor_payload(header.msg_type, &payload)?;
    Ok(Some(ControlFrame {
        request_id: header.request_id,
        message,
    }))
}

async fn read_exact_or_truncated<R>(
    reader: &mut R,
    buf: &mut [u8],
) -> Result<(), ProtocolCodecError>
where
    R: AsyncRead + Unpin,
{
    match reader.read_exact(buf).await {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => {
            Err(ProtocolCodecError::TruncatedFrame)
        }
        Err(err) => Err(ProtocolCodecError::Io(err)),
    }
}

// ============================================================================
// Compact Integer-Key CBOR Helpers
// ============================================================================

struct CborMapBuilder(Vec<(Value, Value)>);

impl CborMapBuilder {
    fn new() -> Self {
        Self(Vec::new())
    }

    fn insert(&mut self, key: i64, val: Value) {
        self.0.push((Value::Integer(Integer::from(key)), val));
    }

    fn insert_opt(&mut self, key: i64, val: Option<Value>) {
        if let Some(v) = val {
            self.insert(key, v);
        }
    }

    fn insert_str(&mut self, key: i64, s: &str) {
        self.insert(key, Value::Text(s.to_owned()));
    }

    fn insert_opt_str(&mut self, key: i64, s: Option<&str>) {
        if let Some(v) = s {
            self.insert_str(key, v);
        }
    }

    fn insert_u64(&mut self, key: i64, n: u64) {
        self.insert(key, Value::Integer(Integer::from(n)));
    }

    fn insert_opt_u64(&mut self, key: i64, n: Option<u64>) {
        if let Some(v) = n {
            self.insert_u64(key, v);
        }
    }

    fn insert_bool(&mut self, key: i64, b: bool) {
        self.insert(key, Value::Bool(b));
    }

    fn build(self) -> Value {
        Value::Map(self.0)
    }
}

struct CborIntMap<'a> {
    message: &'static str,
    entries: Vec<(i64, &'a Value)>,
}

impl<'a> CborIntMap<'a> {
    fn parse(message: &'static str, value: &'a Value) -> Result<Self, ProtocolCodecError> {
        let pairs = match value {
            Value::Map(pairs) => pairs,
            _ => {
                return Err(ProtocolCodecError::CborDecode(format!(
                    "{message} payload must be a CBOR map"
                )));
            }
        };
        let mut entries = Vec::with_capacity(pairs.len());
        for (k, v) in pairs {
            if let Value::Integer(int_key) = k {
                if let Ok(key_i64) = i64::try_from(i128::from(*int_key)) {
                    entries.push((key_i64, v));
                }
            }
            // Unknown non-integer or out-of-range keys are silently ignored for forward compatibility.
        }
        Ok(Self { message, entries })
    }

    fn get(&self, key: i64) -> Option<&'a Value> {
        let mut found = None;
        for &(k, v) in &self.entries {
            if k == key {
                found = Some(v);
            }
        }
        match found {
            Some(Value::Null) => None,
            other => other,
        }
    }

    fn req_value(&self, key: i64, field: &'static str) -> Result<&'a Value, ProtocolCodecError> {
        self.get(key).ok_or(ProtocolCodecError::MissingField {
            message: self.message,
            field,
            key,
        })
    }

    fn req_str(&self, key: i64, field: &'static str) -> Result<String, ProtocolCodecError> {
        match self.req_value(key, field)? {
            Value::Text(s) => Ok(s.clone()),
            other => Err(ProtocolCodecError::InvalidField {
                message: self.message,
                field,
                detail: format!("expected text string, got {other:?}"),
            }),
        }
    }

    fn opt_str(&self, key: i64, field: &'static str) -> Result<Option<String>, ProtocolCodecError> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::Text(s)) => Ok(Some(s.clone())),
            Some(other) => Err(ProtocolCodecError::InvalidField {
                message: self.message,
                field,
                detail: format!("expected text string, got {other:?}"),
            }),
        }
    }

    fn req_bool(&self, key: i64, field: &'static str) -> Result<bool, ProtocolCodecError> {
        match self.req_value(key, field)? {
            Value::Bool(b) => Ok(*b),
            other => Err(ProtocolCodecError::InvalidField {
                message: self.message,
                field,
                detail: format!("expected bool, got {other:?}"),
            }),
        }
    }

    fn opt_bool(&self, key: i64, field: &'static str) -> Result<Option<bool>, ProtocolCodecError> {
        match self.get(key) {
            None => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(other) => Err(ProtocolCodecError::InvalidField {
                message: self.message,
                field,
                detail: format!("expected bool, got {other:?}"),
            }),
        }
    }

    fn req_u64(&self, key: i64, field: &'static str) -> Result<u64, ProtocolCodecError> {
        parse_u64(self.message, field, self.req_value(key, field)?)
    }

    fn opt_u64(&self, key: i64, field: &'static str) -> Result<Option<u64>, ProtocolCodecError> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => Ok(Some(parse_u64(self.message, field, v)?)),
        }
    }

    fn req_u32(&self, key: i64, field: &'static str) -> Result<u32, ProtocolCodecError> {
        let v = self.req_u64(key, field)?;
        u32::try_from(v).map_err(|_| ProtocolCodecError::InvalidField {
            message: self.message,
            field,
            detail: format!("value {v} exceeds u32 range"),
        })
    }

    fn req_u16(&self, key: i64, field: &'static str) -> Result<u16, ProtocolCodecError> {
        let v = self.req_u64(key, field)?;
        u16::try_from(v).map_err(|_| ProtocolCodecError::InvalidField {
            message: self.message,
            field,
            detail: format!("value {v} exceeds u16 range"),
        })
    }

    fn opt_u16(&self, key: i64, field: &'static str) -> Result<Option<u16>, ProtocolCodecError> {
        match self.opt_u64(key, field)? {
            None => Ok(None),
            Some(v) => u16::try_from(v).map(Some).map_err(|_| {
                ProtocolCodecError::InvalidField {
                    message: self.message,
                    field,
                    detail: format!("value {v} exceeds u16 range"),
                }
            }),
        }
    }

    fn req_enum<T>(&self, key: i64, field: &'static str) -> Result<T, ProtocolCodecError>
    where
        T: FromStr,
        T::Err: std::fmt::Display,
    {
        let s = self.req_str(key, field)?;
        s.parse::<T>().map_err(|e| ProtocolCodecError::InvalidField {
            message: self.message,
            field,
            detail: e.to_string(),
        })
    }

    fn opt_enum<T>(&self, key: i64, field: &'static str) -> Result<Option<T>, ProtocolCodecError>
    where
        T: FromStr,
        T::Err: std::fmt::Display,
    {
        match self.opt_str(key, field)? {
            None => Ok(None),
            Some(s) => s
                .parse::<T>()
                .map(Some)
                .map_err(|e| ProtocolCodecError::InvalidField {
                    message: self.message,
                    field,
                    detail: e.to_string(),
                }),
        }
    }

    fn req_array(&self, key: i64, field: &'static str) -> Result<&'a [Value], ProtocolCodecError> {
        match self.req_value(key, field)? {
            Value::Array(items) => Ok(items.as_slice()),
            other => Err(ProtocolCodecError::InvalidField {
                message: self.message,
                field,
                detail: format!("expected array, got {other:?}"),
            }),
        }
    }
}

fn parse_u64(
    message: &'static str,
    field: &'static str,
    value: &Value,
) -> Result<u64, ProtocolCodecError> {
    match value {
        Value::Integer(n) => u64::try_from(i128::from(*n)).map_err(|_| {
            ProtocolCodecError::InvalidField {
                message,
                field,
                detail: format!("integer {} is out of u64 range", i128::from(*n)),
            }
        }),
        other => Err(ProtocolCodecError::InvalidField {
            message,
            field,
            detail: format!("expected unsigned integer, got {other:?}"),
        }),
    }
}

// ============================================================================
// Nested Object CBOR Codecs
// ============================================================================

fn encode_identity_quota(q: &IdentityQuota) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_u64(1, u64::from(q.max_mappings_per_session));
    b.insert_str(2, q.allowed_protocols.as_str());
    b.insert_u64(3, q.max_single_duration_sec);
    b.insert_u64(4, q.max_total_duration_sec);
    b.insert_u64(5, q.bandwidth_limit_kbps);
    b.build()
}

fn decode_identity_quota(v: &Value) -> Result<IdentityQuota, ProtocolCodecError> {
    let m = CborIntMap::parse("IdentityQuota", v)?;
    Ok(IdentityQuota {
        max_mappings_per_session: m.req_u32(1, "max_mappings_per_session")?,
        allowed_protocols: m.req_enum::<AllowedProtocols>(2, "allowed_protocols")?,
        max_single_duration_sec: m.req_u64(3, "max_single_duration_sec")?,
        max_total_duration_sec: m.req_u64(4, "max_total_duration_sec")?,
        bandwidth_limit_kbps: m.req_u64(5, "bandwidth_limit_kbps")?,
    })
}

fn encode_mapping_rule_input(r: &MappingRuleInput) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_str(1, &r.local_rule_id);
    b.insert_str(2, r.protocol.as_str());
    b.insert_str(3, &r.target_ip);
    b.insert_u64(4, u64::from(r.target_port));
    b.insert_opt_str(5, r.remark.as_deref());
    b.build()
}

fn decode_mapping_rule_input(v: &Value) -> Result<MappingRuleInput, ProtocolCodecError> {
    let m = CborIntMap::parse("MappingRuleInput", v)?;
    Ok(MappingRuleInput {
        local_rule_id: m.req_str(1, "local_rule_id")?,
        protocol: m.req_enum::<MappingProtocol>(2, "protocol")?,
        target_ip: m.req_str(3, "target_ip")?,
        target_port: m.req_u16(4, "target_port")?,
        remark: m.opt_str(5, "remark")?,
    })
}

fn encode_pending_approval(p: &PendingApprovalSummary) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_str(1, &p.approval_id);
    b.insert_str(2, p.request_type.as_str());
    b.insert_u64(3, p.created_at_ms);
    b.build()
}

fn decode_pending_approval(v: &Value) -> Result<PendingApprovalSummary, ProtocolCodecError> {
    let m = CborIntMap::parse("PendingApprovalSummary", v)?;
    Ok(PendingApprovalSummary {
        approval_id: m.req_str(1, "approval_id")?,
        request_type: m.req_enum::<ApprovalType>(2, "request_type")?,
        created_at_ms: m.req_u64(3, "created_at_ms")?,
    })
}

fn encode_mapping_snapshot(ms: &MappingSnapshot) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_str(1, &ms.mapping_id);
    b.insert_str(2, &ms.local_rule_id);
    b.insert_u64(3, u64::from(ms.mapping_slot));
    b.insert_str(4, ms.protocol.as_str());
    b.insert_str(5, &ms.target_ip);
    b.insert_u64(6, u64::from(ms.target_port));
    b.insert_str(7, &ms.remark);
    b.insert_opt_u64(8, ms.public_port.map(u64::from));
    b.insert_str(9, ms.status.as_str());
    b.insert_str(10, ms.target_health.as_str());
    b.insert_u64(11, ms.active_conns);
    b.insert_u64(12, ms.bytes_in);
    b.insert_u64(13, ms.bytes_out);
    b.insert_opt_str(14, ms.decision_note.as_deref());
    b.build()
}

fn decode_mapping_snapshot(v: &Value) -> Result<MappingSnapshot, ProtocolCodecError> {
    let m = CborIntMap::parse("MappingSnapshot", v)?;
    Ok(MappingSnapshot {
        mapping_id: m.req_str(1, "mapping_id")?,
        local_rule_id: m.req_str(2, "local_rule_id")?,
        mapping_slot: m.req_u16(3, "mapping_slot")?,
        protocol: m.req_enum::<MappingProtocol>(4, "protocol")?,
        target_ip: m.req_str(5, "target_ip")?,
        target_port: m.req_u16(6, "target_port")?,
        remark: m.opt_str(7, "remark")?.unwrap_or_default(),
        public_port: m.opt_u16(8, "public_port")?,
        status: m.req_enum::<MappingStatus>(9, "status")?,
        target_health: m
            .opt_enum::<TargetHealth>(10, "target_health")?
            .unwrap_or_default(),
        active_conns: m.opt_u64(11, "active_conns")?.unwrap_or(0),
        bytes_in: m.opt_u64(12, "bytes_in")?.unwrap_or(0),
        bytes_out: m.opt_u64(13, "bytes_out")?.unwrap_or(0),
        decision_note: m.opt_str(14, "decision_note")?,
    })
}

fn encode_state_snapshot(s: &StateSnapshot) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_u64(1, s.server_now_ms);
    b.insert_str(2, &s.session_id);
    b.insert_str(3, s.session_status.as_str());
    b.insert_opt_u64(4, s.expires_at_ms);
    b.insert_str(5, &s.public_host);
    b.insert_opt(6, s.pending_approval.as_ref().map(encode_pending_approval));
    let mappings = s.mappings.iter().map(encode_mapping_snapshot).collect();
    b.insert(7, Value::Array(mappings));
    b.build()
}

fn decode_state_snapshot(v: &Value) -> Result<StateSnapshot, ProtocolCodecError> {
    let m = CborIntMap::parse("StateSnapshot", v)?;
    let raw_mappings = m.req_array(7, "mappings")?;
    let mut mappings = Vec::with_capacity(raw_mappings.len());
    for item in raw_mappings {
        mappings.push(decode_mapping_snapshot(item)?);
    }
    Ok(StateSnapshot {
        server_now_ms: m.req_u64(1, "server_now_ms")?,
        session_id: m.req_str(2, "session_id")?,
        session_status: m.req_enum::<SessionStatus>(3, "session_status")?,
        expires_at_ms: m.opt_u64(4, "expires_at_ms")?,
        public_host: m.req_str(5, "public_host")?,
        pending_approval: match m.get(6) {
            None => None,
            Some(val) => Some(decode_pending_approval(val)?),
        },
        mappings,
    })
}

// ============================================================================
// Per-Message CBOR Codecs (0x01 .. 0x0E)
// ============================================================================

fn encode_hello_req(msg: &HelloReq) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_str(1, &msg.identity_id);
    b.insert_str(2, &msg.secret);
    b.insert_str(3, &msg.instance_id);
    b.insert_opt_str(4, msg.session_remark.as_deref());
    b.insert_str(5, &msg.hostname);
    b.insert_str(6, msg.platform.as_str());
    b.insert_str(7, msg.arch.as_str());
    b.insert_str(8, &msg.client_version);
    b.build()
}

fn decode_hello_req(v: &Value) -> Result<HelloReq, ProtocolCodecError> {
    let m = CborIntMap::parse("HelloReq", v)?;
    Ok(HelloReq {
        identity_id: m.req_str(1, "identity_id")?,
        secret: m.req_str(2, "secret")?,
        instance_id: m.req_str(3, "instance_id")?,
        session_remark: m.opt_str(4, "session_remark")?,
        hostname: m.req_str(5, "hostname")?,
        platform: m.req_enum::<Platform>(6, "platform")?,
        arch: m.req_enum::<Arch>(7, "arch")?,
        client_version: m.req_str(8, "client_version")?,
    })
}

fn encode_hello_resp(msg: &HelloResp) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_bool(1, msg.accepted);
    b.insert_opt_str(2, msg.error_code.map(ErrorCode::as_str));
    b.insert_opt_str(3, msg.error_msg.as_deref());
    b.insert_opt_str(4, msg.session_id.as_deref());
    b.insert_bool(5, msg.resumed);
    b.insert_opt_str(6, msg.approval_mode.map(ApprovalMode::as_str));
    b.insert_opt(7, msg.quota.as_ref().map(encode_identity_quota));
    b.insert_u64(8, msg.server_now_ms);
    b.insert_opt(9, msg.snapshot.as_ref().map(encode_state_snapshot));
    b.build()
}

fn decode_hello_resp(v: &Value) -> Result<HelloResp, ProtocolCodecError> {
    let m = CborIntMap::parse("HelloResp", v)?;
    Ok(HelloResp {
        accepted: m.req_bool(1, "accepted")?,
        error_code: m.opt_enum::<ErrorCode>(2, "error_code")?,
        error_msg: m.opt_str(3, "error_msg")?,
        session_id: m.opt_str(4, "session_id")?,
        resumed: m.opt_bool(5, "resumed")?.unwrap_or(false),
        approval_mode: m.opt_enum::<ApprovalMode>(6, "approval_mode")?,
        quota: match m.get(7) {
            None => None,
            Some(val) => Some(decode_identity_quota(val)?),
        },
        server_now_ms: m.req_u64(8, "server_now_ms")?,
        snapshot: match m.get(9) {
            None => None,
            Some(val) => Some(decode_state_snapshot(val)?),
        },
    })
}

fn encode_sync_mappings_req(msg: &SyncMappingsReq) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_opt_str(1, msg.session_remark.as_deref());
    b.insert_opt_u64(2, msg.requested_duration_sec);
    let items = msg.mappings.iter().map(encode_mapping_rule_input).collect();
    b.insert(3, Value::Array(items));
    b.build()
}

fn decode_sync_mappings_req(v: &Value) -> Result<SyncMappingsReq, ProtocolCodecError> {
    let m = CborIntMap::parse("SyncMappingsReq", v)?;
    let raw_mappings = m.req_array(3, "mappings")?;
    let mut mappings = Vec::with_capacity(raw_mappings.len());
    for item in raw_mappings {
        mappings.push(decode_mapping_rule_input(item)?);
    }
    Ok(SyncMappingsReq {
        session_remark: m.opt_str(1, "session_remark")?,
        requested_duration_sec: m.opt_u64(2, "requested_duration_sec")?,
        mappings,
    })
}

fn encode_sync_mappings_resp(msg: &SyncMappingsResp) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_str(1, msg.result.as_str());
    b.insert_opt_str(2, msg.approval_id.as_deref());
    b.insert_opt_str(3, msg.error_code.map(ErrorCode::as_str));
    b.insert_opt_str(4, msg.error_msg.as_deref());
    b.insert_opt(5, msg.snapshot.as_ref().map(encode_state_snapshot));
    b.build()
}

fn decode_sync_mappings_resp(v: &Value) -> Result<SyncMappingsResp, ProtocolCodecError> {
    let m = CborIntMap::parse("SyncMappingsResp", v)?;
    Ok(SyncMappingsResp {
        result: m.req_enum::<SyncMappingsResult>(1, "result")?,
        approval_id: m.opt_str(2, "approval_id")?,
        error_code: m.opt_enum::<ErrorCode>(3, "error_code")?,
        error_msg: m.opt_str(4, "error_msg")?,
        snapshot: match m.get(5) {
            None => None,
            Some(val) => Some(decode_state_snapshot(val)?),
        },
    })
}

fn encode_renew_session_req(msg: &RenewSessionReq) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_u64(1, msg.extend_duration_sec);
    b.insert_opt_str(2, msg.reason.as_deref());
    b.build()
}

fn decode_renew_session_req(v: &Value) -> Result<RenewSessionReq, ProtocolCodecError> {
    let m = CborIntMap::parse("RenewSessionReq", v)?;
    Ok(RenewSessionReq {
        extend_duration_sec: m.req_u64(1, "extend_duration_sec")?,
        reason: m.opt_str(2, "reason")?,
    })
}

fn encode_renew_session_resp(msg: &RenewSessionResp) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_str(1, msg.result.as_str());
    b.insert_opt_str(2, msg.approval_id.as_deref());
    b.insert_opt_u64(3, msg.new_expires_at_ms);
    b.insert_opt_str(4, msg.error_code.map(ErrorCode::as_str));
    b.insert_opt_str(5, msg.error_msg.as_deref());
    b.insert_opt(6, msg.snapshot.as_ref().map(encode_state_snapshot));
    b.build()
}

fn decode_renew_session_resp(v: &Value) -> Result<RenewSessionResp, ProtocolCodecError> {
    let m = CborIntMap::parse("RenewSessionResp", v)?;
    Ok(RenewSessionResp {
        result: m.req_enum::<RenewSessionResult>(1, "result")?,
        approval_id: m.opt_str(2, "approval_id")?,
        new_expires_at_ms: m.opt_u64(3, "new_expires_at_ms")?,
        error_code: m.opt_enum::<ErrorCode>(4, "error_code")?,
        error_msg: m.opt_str(5, "error_msg")?,
        snapshot: match m.get(6) {
            None => None,
            Some(val) => Some(decode_state_snapshot(val)?),
        },
    })
}

fn encode_session_terminate_push(msg: &SessionTerminatePush) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_str(1, msg.reason_code.as_str());
    b.insert_str(2, &msg.message);
    b.insert_bool(3, msg.allow_reconnect);
    b.build()
}

fn decode_session_terminate_push(v: &Value) -> Result<SessionTerminatePush, ProtocolCodecError> {
    let m = CborIntMap::parse("SessionTerminatePush", v)?;
    Ok(SessionTerminatePush {
        reason_code: m.req_enum::<TerminateReason>(1, "reason_code")?,
        message: m.req_str(2, "message")?,
        allow_reconnect: m.req_bool(3, "allow_reconnect")?,
    })
}

fn encode_ping(msg: &Ping) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_u64(1, msg.client_ts_ms);
    b.build()
}

fn decode_ping(v: &Value) -> Result<Ping, ProtocolCodecError> {
    let m = CborIntMap::parse("Ping", v)?;
    Ok(Ping {
        client_ts_ms: m.req_u64(1, "client_ts_ms")?,
    })
}

fn encode_pong(msg: &Pong) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_u64(1, msg.echo_client_ts_ms);
    b.insert_u64(2, msg.server_now_ms);
    b.build()
}

fn decode_pong(v: &Value) -> Result<Pong, ProtocolCodecError> {
    let m = CborIntMap::parse("Pong", v)?;
    Ok(Pong {
        echo_client_ts_ms: m.req_u64(1, "echo_client_ts_ms")?,
        server_now_ms: m.req_u64(2, "server_now_ms")?,
    })
}

fn encode_target_health_report(msg: &TargetHealthReport) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_str(1, &msg.mapping_id);
    b.insert_str(2, msg.health.as_str());
    b.insert_opt_str(3, msg.error_msg.as_deref());
    b.build()
}

fn decode_target_health_report(v: &Value) -> Result<TargetHealthReport, ProtocolCodecError> {
    let m = CborIntMap::parse("TargetHealthReport", v)?;
    Ok(TargetHealthReport {
        mapping_id: m.req_str(1, "mapping_id")?,
        health: m.req_enum::<TargetHealth>(2, "health")?,
        error_msg: m.opt_str(3, "error_msg")?,
    })
}

fn encode_graceful_close_req(msg: &GracefulCloseReq) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_opt_str(1, msg.reason.as_deref());
    b.build()
}

fn decode_graceful_close_req(v: &Value) -> Result<GracefulCloseReq, ProtocolCodecError> {
    let m = CborIntMap::parse("GracefulCloseReq", v)?;
    Ok(GracefulCloseReq {
        reason: m.opt_str(1, "reason")?,
    })
}

fn encode_graceful_close_ack(msg: &GracefulCloseAck) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_u64(1, u64::from(msg.released_ports_count));
    b.build()
}

fn decode_graceful_close_ack(v: &Value) -> Result<GracefulCloseAck, ProtocolCodecError> {
    let m = CborIntMap::parse("GracefulCloseAck", v)?;
    Ok(GracefulCloseAck {
        released_ports_count: m.req_u32(1, "released_ports_count")?,
    })
}

fn encode_protocol_error(msg: &ProtocolError) -> Value {
    let mut b = CborMapBuilder::new();
    b.insert_str(1, msg.error_code.as_str());
    b.insert_str(2, &msg.message);
    b.build()
}

fn decode_protocol_error(v: &Value) -> Result<ProtocolError, ProtocolCodecError> {
    let m = CborIntMap::parse("ProtocolError", v)?;
    Ok(ProtocolError {
        error_code: m.req_enum::<ErrorCode>(1, "error_code")?,
        message: m.req_str(2, "message")?,
    })
}
