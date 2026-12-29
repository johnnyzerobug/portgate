//! Data plane binary framing for TCP substreams (`TcpOpenHeader` / `TcpOpenAck`)
//! and UDP datagrams (`UdpDatagramFrame`) (`docs/api-and-protocol.md` §2.4).

use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::ProtocolCodecError;

/// Stream kind byte identifying a TCP data substream (`0x10`).
pub const TCP_STREAM_KIND: u8 = 0x10;

/// Stream kind byte identifying the dedicated UDP multiplexing substream over TLS/TCP fallback (`0x20`).
pub const UDP_STREAM_KIND: u8 = 0x20;

/// Current data plane binary header version (`0x01`).
pub const DATA_STREAM_VERSION: u8 = 0x01;

/// IPv4 address family marker inside `TcpOpenHeader`.
pub const ADDR_FAMILY_IPV4: u8 = 0x04;

/// IPv6 address family marker inside `TcpOpenHeader`.
pub const ADDR_FAMILY_IPV6: u8 = 0x06;

/// Fixed prefix size of `TcpOpenHeader` before the variable-length IP + port tail.
const TCP_OPEN_PREFIX_LEN: usize = 5;

/// Encoded byte size of `TcpOpenHeader` with an IPv4 source address (`5 + 4 + 2 = 11`).
pub const TCP_OPEN_HEADER_IPV4_LEN: usize = 11;

/// Encoded byte size of `TcpOpenHeader` with an IPv6 source address (`5 + 16 + 2 = 23`).
pub const TCP_OPEN_HEADER_IPV6_LEN: usize = 23;

/// Fixed 8-byte header size of [`UdpDatagramFrame`]: `mapping_slot(2) | virtual_flow_id(4) | payload_len(2)`.
pub const UDP_FRAME_HEADER_LEN: usize = 8;

/// Hard upper bound for a single UDP datagram payload in bytes (`1350`).
pub const MAX_UDP_PAYLOAD_LEN: usize = 1350;

/// Compact opening header written by the server on every new TCP data substream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpOpenHeader {
    pub mapping_slot: u16,
    pub src_ip: IpAddr,
    pub src_port: u16,
}

impl TcpOpenHeader {
    pub const fn new(mapping_slot: u16, src_ip: IpAddr, src_port: u16) -> Self {
        Self {
            mapping_slot,
            src_ip,
            src_port,
        }
    }

    /// Encoded wire length in bytes (`11` for IPv4, `23` for IPv6).
    pub const fn encoded_len(&self) -> usize {
        match self.src_ip {
            IpAddr::V4(_) => TCP_OPEN_HEADER_IPV4_LEN,
            IpAddr::V6(_) => TCP_OPEN_HEADER_IPV6_LEN,
        }
    }

    /// Encodes the header into `buf`.
    pub fn encode(&self, buf: &mut BytesMut) {
        buf.reserve(self.encoded_len());
        buf.put_u8(TCP_STREAM_KIND);
        buf.put_u8(DATA_STREAM_VERSION);
        buf.put_u16(self.mapping_slot);
        match self.src_ip {
            IpAddr::V4(v4) => {
                buf.put_u8(ADDR_FAMILY_IPV4);
                buf.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                buf.put_u8(ADDR_FAMILY_IPV6);
                buf.extend_from_slice(&v6.octets());
            }
        }
        buf.put_u16(self.src_port);
    }

    /// Encodes the header into a standalone [`Bytes`] buffer.
    pub fn to_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(self.encoded_len());
        self.encode(&mut buf);
        buf.freeze()
    }

    /// Decodes a `TcpOpenHeader` from the front of `bytes`, returning `(header, consumed_bytes)`.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, usize), ProtocolCodecError> {
        if bytes.len() < TCP_OPEN_PREFIX_LEN {
            return Err(ProtocolCodecError::TruncatedFrame);
        }
        let mut cursor = bytes;
        let stream_kind = cursor.get_u8();
        if stream_kind != TCP_STREAM_KIND {
            return Err(ProtocolCodecError::InvalidStreamKind(stream_kind));
        }
        let version = cursor.get_u8();
        if version != DATA_STREAM_VERSION {
            return Err(ProtocolCodecError::UnsupportedVersion(version));
        }
        let mapping_slot = cursor.get_u16();
        let addr_family = cursor.get_u8();

        match addr_family {
            ADDR_FAMILY_IPV4 => {
                if bytes.len() < TCP_OPEN_HEADER_IPV4_LEN {
                    return Err(ProtocolCodecError::TruncatedFrame);
                }
                let mut octets = [0u8; 4];
                cursor.copy_to_slice(&mut octets);
                let src_port = cursor.get_u16();
                Ok((
                    Self {
                        mapping_slot,
                        src_ip: IpAddr::V4(Ipv4Addr::from(octets)),
                        src_port,
                    },
                    TCP_OPEN_HEADER_IPV4_LEN,
                ))
            }
            ADDR_FAMILY_IPV6 => {
                if bytes.len() < TCP_OPEN_HEADER_IPV6_LEN {
                    return Err(ProtocolCodecError::TruncatedFrame);
                }
                let mut octets = [0u8; 16];
                cursor.copy_to_slice(&mut octets);
                let src_port = cursor.get_u16();
                Ok((
                    Self {
                        mapping_slot,
                        src_ip: IpAddr::V6(Ipv6Addr::from(octets)),
                        src_port,
                    },
                    TCP_OPEN_HEADER_IPV6_LEN,
                ))
            }
            other => Err(ProtocolCodecError::InvalidAddressFamily(other)),
        }
    }

    /// Decodes a `TcpOpenHeader` from an async reader.
    pub async fn read_async<R>(reader: &mut R) -> Result<Self, ProtocolCodecError>
    where
        R: AsyncRead + Unpin,
    {
        let mut prefix = [0u8; TCP_OPEN_PREFIX_LEN];
        read_exact_or_truncated(reader, &mut prefix).await?;

        let stream_kind = prefix[0];
        if stream_kind != TCP_STREAM_KIND {
            return Err(ProtocolCodecError::InvalidStreamKind(stream_kind));
        }
        let version = prefix[1];
        if version != DATA_STREAM_VERSION {
            return Err(ProtocolCodecError::UnsupportedVersion(version));
        }
        let mapping_slot = u16::from_be_bytes([prefix[2], prefix[3]]);
        let addr_family = prefix[4];

        match addr_family {
            ADDR_FAMILY_IPV4 => {
                let mut tail = [0u8; 6];
                read_exact_or_truncated(reader, &mut tail).await?;
                let src_ip = IpAddr::V4(Ipv4Addr::new(tail[0], tail[1], tail[2], tail[3]));
                let src_port = u16::from_be_bytes([tail[4], tail[5]]);
                Ok(Self {
                    mapping_slot,
                    src_ip,
                    src_port,
                })
            }
            ADDR_FAMILY_IPV6 => {
                let mut tail = [0u8; 18];
                read_exact_or_truncated(reader, &mut tail).await?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&tail[..16]);
                let src_ip = IpAddr::V6(Ipv6Addr::from(octets));
                let src_port = u16::from_be_bytes([tail[16], tail[17]]);
                Ok(Self {
                    mapping_slot,
                    src_ip,
                    src_port,
                })
            }
            other => Err(ProtocolCodecError::InvalidAddressFamily(other)),
        }
    }

    /// Writes this `TcpOpenHeader` to an async writer and flushes it.
    pub async fn write_async<W>(&self, writer: &mut W) -> Result<(), ProtocolCodecError>
    where
        W: AsyncWrite + Unpin,
    {
        let bytes = self.to_bytes();
        writer.write_all(&bytes).await?;
        writer.flush().await?;
        Ok(())
    }
}

/// 1-byte acknowledgment written back by the client after receiving [`TcpOpenHeader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TcpOpenAck {
    /// Private LAN target dialed successfully; raw bidirectional byte streaming begins.
    Ok = 0x00,
    /// Private LAN target dial failed or timed out (5s).
    TargetUnreachable = 0x01,
    /// Unknown or inactive `mapping_slot`; security-rejected.
    InvalidMapping = 0x02,
}

impl TcpOpenAck {
    pub const fn to_byte(self) -> u8 {
        self as u8
    }

    pub const fn from_byte(byte: u8) -> Result<Self, ProtocolCodecError> {
        match byte {
            0x00 => Ok(Self::Ok),
            0x01 => Ok(Self::TargetUnreachable),
            0x02 => Ok(Self::InvalidMapping),
            other => Err(ProtocolCodecError::InvalidTcpOpenAck(other)),
        }
    }

    pub async fn write_async<W>(self, writer: &mut W) -> Result<(), ProtocolCodecError>
    where
        W: AsyncWrite + Unpin,
    {
        writer.write_all(&[self.to_byte()]).await?;
        writer.flush().await?;
        Ok(())
    }

    pub async fn read_async<R>(reader: &mut R) -> Result<Self, ProtocolCodecError>
    where
        R: AsyncRead + Unpin,
    {
        let mut buf = [0u8; 1];
        read_exact_or_truncated(reader, &mut buf).await?;
        Self::from_byte(buf[0])
    }
}

/// 8-byte header + payload UDP datagram frame used on both QUIC Datagrams and the
/// TLS/TCP `0x20` UDP multiplexing substream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagramFrame {
    pub mapping_slot: u16,
    pub virtual_flow_id: u32,
    pub payload: Bytes,
}

impl UdpDatagramFrame {
    /// Constructs a validated `UdpDatagramFrame`, rejecting payloads larger than `1350` bytes.
    pub fn new(
        mapping_slot: u16,
        virtual_flow_id: u32,
        payload: Bytes,
    ) -> Result<Self, ProtocolCodecError> {
        if payload.len() > MAX_UDP_PAYLOAD_LEN {
            return Err(ProtocolCodecError::UdpPayloadTooLarge {
                len: payload.len(),
                max: MAX_UDP_PAYLOAD_LEN,
            });
        }
        Ok(Self {
            mapping_slot,
            virtual_flow_id,
            payload,
        })
    }

    /// Encodes the 8-byte header + payload into `buf`, checking the `1350`-byte hard limit.
    pub fn encode(&self, buf: &mut BytesMut) -> Result<(), ProtocolCodecError> {
        if self.payload.len() > MAX_UDP_PAYLOAD_LEN {
            return Err(ProtocolCodecError::UdpPayloadTooLarge {
                len: self.payload.len(),
                max: MAX_UDP_PAYLOAD_LEN,
            });
        }
        buf.reserve(UDP_FRAME_HEADER_LEN + self.payload.len());
        buf.put_u16(self.mapping_slot);
        buf.put_u32(self.virtual_flow_id);
        buf.put_u16(self.payload.len() as u16);
        buf.extend_from_slice(&self.payload);
        Ok(())
    }

    /// Encodes into a standalone [`Bytes`] buffer (ideal for QUIC Datagram sending).
    pub fn to_bytes(&self) -> Result<Bytes, ProtocolCodecError> {
        let mut buf = BytesMut::with_capacity(UDP_FRAME_HEADER_LEN + self.payload.len());
        self.encode(&mut buf)?;
        Ok(buf.freeze())
    }

    /// Decodes a single `UdpDatagramFrame` from an exact-size datagram slice (e.g., QUIC Datagram).
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolCodecError> {
        let (frame, consumed) = Self::decode_prefix(bytes)?;
        if consumed != bytes.len() {
            return Err(ProtocolCodecError::InvalidUdpFrameLength {
                expected: consumed,
                actual: bytes.len(),
            });
        }
        Ok(frame)
    }

    /// Decodes a `UdpDatagramFrame` from the front of `bytes`, returning `(frame, consumed_bytes)`.
    pub fn decode_prefix(bytes: &[u8]) -> Result<(Self, usize), ProtocolCodecError> {
        if bytes.len() < UDP_FRAME_HEADER_LEN {
            return Err(ProtocolCodecError::TruncatedFrame);
        }
        let mut cursor = bytes;
        let mapping_slot = cursor.get_u16();
        let virtual_flow_id = cursor.get_u32();
        let payload_len = usize::from(cursor.get_u16());
        if payload_len > MAX_UDP_PAYLOAD_LEN {
            return Err(ProtocolCodecError::UdpPayloadTooLarge {
                len: payload_len,
                max: MAX_UDP_PAYLOAD_LEN,
            });
        }
        let total_len = UDP_FRAME_HEADER_LEN + payload_len;
        if bytes.len() < total_len {
            return Err(ProtocolCodecError::TruncatedFrame);
        }
        let payload = Bytes::copy_from_slice(&bytes[UDP_FRAME_HEADER_LEN..total_len]);
        Ok((
            Self {
                mapping_slot,
                virtual_flow_id,
                payload,
            },
            total_len,
        ))
    }

    /// Writes this UDP datagram frame to the TLS/TCP UDP multiplexing substream.
    pub async fn write_async<W>(&self, writer: &mut W) -> Result<(), ProtocolCodecError>
    where
        W: AsyncWrite + Unpin,
    {
        let encoded = self.to_bytes()?;
        writer.write_all(&encoded).await?;
        Ok(())
    }

    /// Reads a UDP datagram frame from the TLS/TCP UDP multiplexing substream.
    pub async fn read_async<R>(reader: &mut R) -> Result<Self, ProtocolCodecError>
    where
        R: AsyncRead + Unpin,
    {
        match Self::read_async_opt(reader).await? {
            Some(frame) => Ok(frame),
            None => Err(ProtocolCodecError::TruncatedFrame),
        }
    }

    /// Reads a UDP datagram frame, returning `Ok(None)` on clean EOF at frame boundary.
    pub async fn read_async_opt<R>(reader: &mut R) -> Result<Option<Self>, ProtocolCodecError>
    where
        R: AsyncRead + Unpin,
    {
        let mut hdr = [0u8; UDP_FRAME_HEADER_LEN];
        let first = reader.read(&mut hdr[..1]).await?;
        if first == 0 {
            return Ok(None);
        }
        read_exact_or_truncated(reader, &mut hdr[1..]).await?;

        let mapping_slot = u16::from_be_bytes([hdr[0], hdr[1]]);
        let virtual_flow_id = u32::from_be_bytes([hdr[2], hdr[3], hdr[4], hdr[5]]);
        let payload_len = usize::from(u16::from_be_bytes([hdr[6], hdr[7]]));
        if payload_len > MAX_UDP_PAYLOAD_LEN {
            return Err(ProtocolCodecError::UdpPayloadTooLarge {
                len: payload_len,
                max: MAX_UDP_PAYLOAD_LEN,
            });
        }
        let mut payload = vec![0u8; payload_len];
        if payload_len > 0 {
            read_exact_or_truncated(reader, &mut payload).await?;
        }
        Ok(Some(Self {
            mapping_slot,
            virtual_flow_id,
            payload: Bytes::from(payload),
        }))
    }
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
