//! Wire protocol definitions and codecs for the `iroh-relay-v4` UDP data plane.
//!
//! All multi-byte integers are encoded in network byte order (big-endian). Every frame has a
//! fixed-size header so both user-space slow path and Linux eBPF fast path can validate and
//! forward datagrams in-place without length-prefix parsing or payload reallocation.

use bytes::{BufMut, BytesMut};
use iroh_base::{EndpointId, KeyParsingError};
use n0_error::{e, ensure, stack_error};

use crate::KeyCache;

/// Magic byte identifying `iroh-relay` UDP packets (`'I'`).
pub const UDP_MAGIC: u8 = 0x49;

/// Wire version encoded in the upper nibble of `ver_type`.
pub const UDP_WIRE_VERSION: u8 = 1;

/// `ver_type` byte for [`UdpMsgKind::Data`].
pub const VER_TYPE_DATA: u8 = (UDP_WIRE_VERSION << 4) | 0x01;
/// `ver_type` byte for [`UdpMsgKind::BindReq`].
pub const VER_TYPE_BIND_REQ: u8 = (UDP_WIRE_VERSION << 4) | 0x02;
/// `ver_type` byte for [`UdpMsgKind::BindChallenge`].
pub const VER_TYPE_BIND_CHALLENGE: u8 = (UDP_WIRE_VERSION << 4) | 0x03;
/// `ver_type` byte for [`UdpMsgKind::BindConfirm`].
pub const VER_TYPE_BIND_CONFIRM: u8 = (UDP_WIRE_VERSION << 4) | 0x04;
/// `ver_type` byte for [`UdpMsgKind::BindAck`].
pub const VER_TYPE_BIND_ACK: u8 = (UDP_WIRE_VERSION << 4) | 0x05;
/// `ver_type` byte for [`UdpMsgKind::Ping`].
pub const VER_TYPE_PING: u8 = (UDP_WIRE_VERSION << 4) | 0x06;
/// `ver_type` byte for [`UdpMsgKind::Pong`].
pub const VER_TYPE_PONG: u8 = (UDP_WIRE_VERSION << 4) | 0x07;

/// Fixed header length in bytes for [`UdpMsgKind::Data`].
pub const DATA_HEADER_LEN: usize = 40;
/// Fixed packet length in bytes for [`UdpMsgKind::BindReq`].
pub const BIND_REQ_LEN: usize = 48;
/// Fixed packet length in bytes for [`UdpMsgKind::BindChallenge`].
pub const BIND_CHALLENGE_LEN: usize = 56;
/// Fixed packet length in bytes for [`UdpMsgKind::BindConfirm`].
pub const BIND_CONFIRM_LEN: usize = 48;
/// Fixed packet length in bytes for [`UdpMsgKind::BindAck`].
pub const BIND_ACK_LEN: usize = 48;
/// Fixed packet length in bytes for [`UdpMsgKind::Ping`] and [`UdpMsgKind::Pong`].
pub const PING_PONG_LEN: usize = 32;

/// Default maximum inner QUIC payload allowed over UDP (excluding the 40-byte relay header).
pub const DEFAULT_MAX_UDP_PAYLOAD: u16 = 1280;

/// Flag on [`UdpBindReq`] indicating this is a NAT rebind request.
pub const BIND_REQ_FLAG_REBIND: u16 = 1 << 0;
/// Flag on [`UdpBindAck`] indicating the relay server has eBPF fastpath enabled.
pub const BIND_ACK_FLAG_FASTPATH: u16 = 1 << 0;
/// Flag on [`UdpPong`] indicating the source address of the `Ping` did not match `bound_addr`.
pub const PONG_FLAG_ADDR_MISMATCH: u16 = 1 << 0;

/// Direction tag for client-to-server control MACs.
pub const DIR_C2S: u8 = 0x01;
/// Direction tag for server-to-client control MACs.
pub const DIR_S2C: u8 = 0x02;

const DOMAIN_BIND_REQ: &[u8] = b"iroh-relay-v4 udp bind req";
const DOMAIN_BIND_CHALLENGE: &[u8] = b"iroh-relay-v4 udp bind chal";
const DOMAIN_BIND_CONFIRM: &[u8] = b"iroh-relay-v4 udp bind conf";
const DOMAIN_BIND_ACK: &[u8] = b"iroh-relay-v4 udp bind ack";
const DOMAIN_PING_PONG: &[u8] = b"iroh-relay-v4 udp ping";

/// Errors produced when decoding or validating `iroh-relay-v4` UDP wire packets.
#[stack_error(derive, add_meta, from_sources)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum UdpProtoError {
    #[error("UDP packet too short (expected at least {min} bytes, got {actual})")]
    TooShort { min: usize, actual: usize },
    #[error("Invalid UDP relay magic byte: 0x{magic:02x}")]
    InvalidMagic { magic: u8 },
    #[error("Unsupported UDP relay wire version: {version}")]
    UnsupportedVersion { version: u8 },
    #[error("Unknown UDP relay message type: 0x{ver_type:02x}")]
    UnknownMsgType { ver_type: u8 },
    #[error("Invalid packet length for message type (expected {expected}, got {actual})")]
    InvalidLength { expected: usize, actual: usize },
    #[error("Invalid endpoint id")]
    InvalidEndpointId { source: KeyParsingError },
    #[error("Invalid control packet MAC")]
    InvalidMac {},
    #[error("Empty QUIC payload in UDP data packet")]
    EmptyPayload {},
}

/// Discriminant for `iroh-relay-v4` UDP wire messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UdpMsgKind {
    /// Relayed QUIC datagram packet.
    Data,
    /// Client-to-server bind / NAT-rebind initiation.
    BindReq,
    /// Server-to-client return-reachability challenge.
    BindChallenge,
    /// Client-to-server challenge confirmation.
    BindConfirm,
    /// Server-to-client final bind acknowledgement.
    BindAck,
    /// Client-to-server UDP keepalive probe.
    Ping,
    /// Server-to-client UDP keepalive response.
    Pong,
}

impl UdpMsgKind {
    /// Parses the message kind from the two-byte packet prefix `(magic, ver_type)`.
    pub fn from_prefix(magic: u8, ver_type: u8) -> Result<Self, UdpProtoError> {
        ensure!(magic == UDP_MAGIC, UdpProtoError::InvalidMagic { magic });
        let version = ver_type >> 4;
        ensure!(
            version == UDP_WIRE_VERSION,
            UdpProtoError::UnsupportedVersion { version }
        );
        match ver_type {
            VER_TYPE_DATA => Ok(Self::Data),
            VER_TYPE_BIND_REQ => Ok(Self::BindReq),
            VER_TYPE_BIND_CHALLENGE => Ok(Self::BindChallenge),
            VER_TYPE_BIND_CONFIRM => Ok(Self::BindConfirm),
            VER_TYPE_BIND_ACK => Ok(Self::BindAck),
            VER_TYPE_PING => Ok(Self::Ping),
            VER_TYPE_PONG => Ok(Self::Pong),
            _ => Err(e!(UdpProtoError::UnknownMsgType { ver_type })),
        }
    }
}

/// Validates the common 8-byte prefix (`magic`, `ver_type`, `session_id`) of any UDP packet.
pub fn peek_header(buf: &[u8]) -> Result<(UdpMsgKind, u32), UdpProtoError> {
    ensure!(
        buf.len() >= 8,
        UdpProtoError::TooShort {
            min: 8,
            actual: buf.len()
        }
    );
    let kind = UdpMsgKind::from_prefix(buf[0], buf[1])?;
    let session_id = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    Ok((kind, session_id))
}

/// Fixed 40-byte header for relayed QUIC datagrams (`ver_type = 0x11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpDataHeader {
    /// Explicit congestion notification codepoint.
    pub ecn: Option<noq_proto::EcnCodepoint>,
    /// Reserved flags byte (must be 0 on send).
    pub flags: u8,
    /// Session identifier (source session on uplink, destination session on downlink).
    pub session_id: u32,
    /// Peer endpoint identifier (destination on uplink, source on downlink).
    pub endpoint_id: EndpointId,
}

impl UdpDataHeader {
    /// Encodes the 40-byte header into `dst`.
    ///
    /// Returns an error if `dst.len() < DATA_HEADER_LEN`.
    pub fn encode_into(&self, dst: &mut [u8]) -> Result<(), UdpProtoError> {
        ensure!(
            dst.len() >= DATA_HEADER_LEN,
            UdpProtoError::TooShort {
                min: DATA_HEADER_LEN,
                actual: dst.len(),
            }
        );
        dst[0] = UDP_MAGIC;
        dst[1] = VER_TYPE_DATA;
        dst[2] = self.ecn.map_or(0, |ecn| ecn as u8);
        dst[3] = self.flags;
        dst[4..8].copy_from_slice(&self.session_id.to_be_bytes());
        dst[8..40].copy_from_slice(self.endpoint_id.as_bytes());
        Ok(())
    }

    /// Encodes a complete UDP `Data` packet containing `payload`.
    pub fn encode_packet(&self, payload: &[u8]) -> BytesMut {
        let mut out = BytesMut::with_capacity(DATA_HEADER_LEN + payload.len());
        out.put_u8(UDP_MAGIC);
        out.put_u8(VER_TYPE_DATA);
        out.put_u8(self.ecn.map_or(0, |ecn| ecn as u8));
        out.put_u8(self.flags);
        out.put_u32(self.session_id);
        out.put_slice(self.endpoint_id.as_bytes());
        out.put_slice(payload);
        out
    }

    /// Decodes a `Data` packet without using a [`KeyCache`].
    pub fn decode(buf: &[u8]) -> Result<(Self, &[u8]), UdpProtoError> {
        Self::decode_inner(buf, None)
    }

    /// Decodes a `Data` packet using `cache` to avoid repeated Ed25519 key validation.
    pub fn decode_cached<'a>(
        buf: &'a [u8],
        cache: &KeyCache,
    ) -> Result<(Self, &'a [u8]), UdpProtoError> {
        Self::decode_inner(buf, Some(cache))
    }

    fn decode_inner<'a>(
        buf: &'a [u8],
        cache: Option<&KeyCache>,
    ) -> Result<(Self, &'a [u8]), UdpProtoError> {
        ensure!(
            buf.len() >= DATA_HEADER_LEN,
            UdpProtoError::TooShort {
                min: DATA_HEADER_LEN,
                actual: buf.len()
            }
        );
        let kind = UdpMsgKind::from_prefix(buf[0], buf[1])?;
        ensure!(
            kind == UdpMsgKind::Data,
            UdpProtoError::UnknownMsgType { ver_type: buf[1] }
        );
        let payload = &buf[DATA_HEADER_LEN..];
        ensure!(!payload.is_empty(), UdpProtoError::EmptyPayload);

        let ecn = noq_proto::EcnCodepoint::from_bits(buf[2]);
        let flags = buf[3];
        let session_id = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let endpoint_id = match cache {
            Some(cache) => cache.key_from_slice(&buf[8..40])?,
            None => EndpointId::try_from(&buf[8..40])?,
        };
        Ok((
            Self {
                ecn,
                flags,
                session_id,
                endpoint_id,
            },
            payload,
        ))
    }
}

/// Rewrites a `Data` packet header in-place for relay forwarding without changing length.
///
/// If `inbound_ce` is `true` and the existing relay header ECN value is ECT (`1` or `2`),
/// the ECN byte is upgraded to `Ce` (`3`).
pub fn rewrite_data_header_in_place(
    buf: &mut [u8],
    dst_session_id: u32,
    src_endpoint_id: &EndpointId,
    inbound_ce: bool,
) -> Result<(), UdpProtoError> {
    ensure!(
        buf.len() > DATA_HEADER_LEN,
        UdpProtoError::TooShort {
            min: DATA_HEADER_LEN + 1,
            actual: buf.len()
        }
    );
    let kind = UdpMsgKind::from_prefix(buf[0], buf[1])?;
    ensure!(
        kind == UdpMsgKind::Data,
        UdpProtoError::UnknownMsgType { ver_type: buf[1] }
    );
    if inbound_ce && matches!(buf[2] & 0x03, 1 | 2) {
        buf[2] = 3;
    }
    buf[4..8].copy_from_slice(&dst_session_id.to_be_bytes());
    buf[8..40].copy_from_slice(src_endpoint_id.as_bytes());
    Ok(())
}

/// Client-to-server bind / NAT-rebind initiation (`ver_type = 0x12`, 48 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpBindReq {
    /// Control flags (see [`BIND_REQ_FLAG_REBIND`]).
    pub flags: u16,
    /// Session identifier assigned via `UdpSessionConfig`.
    pub session_id: u32,
    /// Strictly monotonically increasing client nonce per `session_id`.
    pub client_nonce: u64,
}

impl UdpBindReq {
    /// Encodes and authenticates this `BindReq` into a 48-byte buffer.
    pub fn encode(&self, session_key: &[u8; 32]) -> [u8; BIND_REQ_LEN] {
        let mut buf = [0u8; BIND_REQ_LEN];
        buf[0] = UDP_MAGIC;
        buf[1] = VER_TYPE_BIND_REQ;
        buf[2..4].copy_from_slice(&self.flags.to_be_bytes());
        buf[4..8].copy_from_slice(&self.session_id.to_be_bytes());
        buf[8..16].copy_from_slice(&self.client_nonce.to_be_bytes());
        let mac = compute_mac32(session_key, DOMAIN_BIND_REQ, DIR_C2S, &buf[..16]);
        buf[16..48].copy_from_slice(&mac);
        buf
    }

    /// Decodes and verifies a 48-byte `BindReq` against `session_key`.
    pub fn decode_and_verify(buf: &[u8], session_key: &[u8; 32]) -> Result<Self, UdpProtoError> {
        verify_prefix_len_mac32(
            buf,
            BIND_REQ_LEN,
            VER_TYPE_BIND_REQ,
            16,
            session_key,
            DOMAIN_BIND_REQ,
            DIR_C2S,
        )?;
        Ok(Self {
            flags: u16::from_be_bytes([buf[2], buf[3]]),
            session_id: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            client_nonce: u64::from_be_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
        })
    }
}

/// Server-to-client return-reachability challenge (`ver_type = 0x13`, 56 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpBindChallenge {
    /// Control flags (reserved, 0).
    pub flags: u16,
    /// Session identifier.
    pub session_id: u32,
    /// Echoed `client_nonce` from [`UdpBindReq`].
    pub echo_client_nonce: u64,
    /// Random server-generated token bound to the pending source address.
    pub server_token: u64,
}

impl UdpBindChallenge {
    /// Encodes and authenticates this `BindChallenge` into a 56-byte buffer.
    pub fn encode(&self, session_key: &[u8; 32]) -> [u8; BIND_CHALLENGE_LEN] {
        let mut buf = [0u8; BIND_CHALLENGE_LEN];
        buf[0] = UDP_MAGIC;
        buf[1] = VER_TYPE_BIND_CHALLENGE;
        buf[2..4].copy_from_slice(&self.flags.to_be_bytes());
        buf[4..8].copy_from_slice(&self.session_id.to_be_bytes());
        buf[8..16].copy_from_slice(&self.echo_client_nonce.to_be_bytes());
        buf[16..24].copy_from_slice(&self.server_token.to_be_bytes());
        let mac = compute_mac32(session_key, DOMAIN_BIND_CHALLENGE, DIR_S2C, &buf[..24]);
        buf[24..56].copy_from_slice(&mac);
        buf
    }

    /// Decodes and verifies a 56-byte `BindChallenge` against `session_key`.
    pub fn decode_and_verify(buf: &[u8], session_key: &[u8; 32]) -> Result<Self, UdpProtoError> {
        verify_prefix_len_mac32(
            buf,
            BIND_CHALLENGE_LEN,
            VER_TYPE_BIND_CHALLENGE,
            24,
            session_key,
            DOMAIN_BIND_CHALLENGE,
            DIR_S2C,
        )?;
        Ok(Self {
            flags: u16::from_be_bytes([buf[2], buf[3]]),
            session_id: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            echo_client_nonce: u64::from_be_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
            server_token: u64::from_be_bytes([
                buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
            ]),
        })
    }
}

/// Client-to-server challenge confirmation (`ver_type = 0x14`, 48 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpBindConfirm {
    /// Control flags (reserved, 0).
    pub flags: u16,
    /// Session identifier.
    pub session_id: u32,
    /// `server_token` copied from [`UdpBindChallenge`].
    pub server_token: u64,
}

impl UdpBindConfirm {
    /// Encodes and authenticates this `BindConfirm` into a 48-byte buffer.
    pub fn encode(&self, session_key: &[u8; 32]) -> [u8; BIND_CONFIRM_LEN] {
        let mut buf = [0u8; BIND_CONFIRM_LEN];
        buf[0] = UDP_MAGIC;
        buf[1] = VER_TYPE_BIND_CONFIRM;
        buf[2..4].copy_from_slice(&self.flags.to_be_bytes());
        buf[4..8].copy_from_slice(&self.session_id.to_be_bytes());
        buf[8..16].copy_from_slice(&self.server_token.to_be_bytes());
        let mac = compute_mac32(session_key, DOMAIN_BIND_CONFIRM, DIR_C2S, &buf[..16]);
        buf[16..48].copy_from_slice(&mac);
        buf
    }

    /// Decodes and verifies a 48-byte `BindConfirm` against `session_key`.
    pub fn decode_and_verify(buf: &[u8], session_key: &[u8; 32]) -> Result<Self, UdpProtoError> {
        verify_prefix_len_mac32(
            buf,
            BIND_CONFIRM_LEN,
            VER_TYPE_BIND_CONFIRM,
            16,
            session_key,
            DOMAIN_BIND_CONFIRM,
            DIR_C2S,
        )?;
        Ok(Self {
            flags: u16::from_be_bytes([buf[2], buf[3]]),
            session_id: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            server_token: u64::from_be_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
        })
    }
}

/// Server-to-client final bind acknowledgement (`ver_type = 0x15`, 48 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpBindAck {
    /// Control flags (see [`BIND_ACK_FLAG_FASTPATH`]).
    pub flags: u16,
    /// Session identifier.
    pub session_id: u32,
    /// Echoed `server_token` from [`UdpBindConfirm`].
    pub echo_token: u64,
}

impl UdpBindAck {
    /// Encodes and authenticates this `BindAck` into a 48-byte buffer.
    pub fn encode(&self, session_key: &[u8; 32]) -> [u8; BIND_ACK_LEN] {
        let mut buf = [0u8; BIND_ACK_LEN];
        buf[0] = UDP_MAGIC;
        buf[1] = VER_TYPE_BIND_ACK;
        buf[2..4].copy_from_slice(&self.flags.to_be_bytes());
        buf[4..8].copy_from_slice(&self.session_id.to_be_bytes());
        buf[8..16].copy_from_slice(&self.echo_token.to_be_bytes());
        let mac = compute_mac32(session_key, DOMAIN_BIND_ACK, DIR_S2C, &buf[..16]);
        buf[16..48].copy_from_slice(&mac);
        buf
    }

    /// Decodes and verifies a 48-byte `BindAck` against `session_key`.
    pub fn decode_and_verify(buf: &[u8], session_key: &[u8; 32]) -> Result<Self, UdpProtoError> {
        verify_prefix_len_mac32(
            buf,
            BIND_ACK_LEN,
            VER_TYPE_BIND_ACK,
            16,
            session_key,
            DOMAIN_BIND_ACK,
            DIR_S2C,
        )?;
        Ok(Self {
            flags: u16::from_be_bytes([buf[2], buf[3]]),
            session_id: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            echo_token: u64::from_be_bytes([
                buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
            ]),
        })
    }
}

/// Client-to-server UDP keepalive probe (`ver_type = 0x16`, 32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpPing {
    /// Control flags (reserved, 0).
    pub flags: u16,
    /// Session identifier.
    pub session_id: u32,
    /// Probe identifier echoed in [`UdpPong`].
    pub ping_id: u64,
}

impl UdpPing {
    /// Encodes and authenticates this `Ping` into a 32-byte buffer.
    pub fn encode(&self, session_key: &[u8; 32]) -> [u8; PING_PONG_LEN] {
        encode_ping_pong(
            VER_TYPE_PING,
            DIR_C2S,
            self.flags,
            self.session_id,
            self.ping_id,
            session_key,
        )
    }

    /// Decodes and verifies a 32-byte `Ping` against `session_key`.
    pub fn decode_and_verify(buf: &[u8], session_key: &[u8; 32]) -> Result<Self, UdpProtoError> {
        let (flags, session_id, ping_id) =
            decode_ping_pong(buf, VER_TYPE_PING, DIR_C2S, session_key)?;
        Ok(Self {
            flags,
            session_id,
            ping_id,
        })
    }
}

/// Server-to-client UDP keepalive response (`ver_type = 0x17`, 32 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpPong {
    /// Control flags (see [`PONG_FLAG_ADDR_MISMATCH`]).
    pub flags: u16,
    /// Session identifier.
    pub session_id: u32,
    /// Echoed `ping_id` from [`UdpPing`].
    pub ping_id: u64,
}

impl UdpPong {
    /// Encodes and authenticates this `Pong` into a 32-byte buffer.
    pub fn encode(&self, session_key: &[u8; 32]) -> [u8; PING_PONG_LEN] {
        encode_ping_pong(
            VER_TYPE_PONG,
            DIR_S2C,
            self.flags,
            self.session_id,
            self.ping_id,
            session_key,
        )
    }

    /// Decodes and verifies a 32-byte `Pong` against `session_key`.
    pub fn decode_and_verify(buf: &[u8], session_key: &[u8; 32]) -> Result<Self, UdpProtoError> {
        let (flags, session_id, ping_id) =
            decode_ping_pong(buf, VER_TYPE_PONG, DIR_S2C, session_key)?;
        Ok(Self {
            flags,
            session_id,
            ping_id,
        })
    }
}

fn compute_mac32(key: &[u8; 32], domain: &[u8], direction: u8, body: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(domain);
    hasher.update(&[direction]);
    hasher.update(body);
    *hasher.finalize().as_bytes()
}

fn verify_prefix_len_mac32(
    buf: &[u8],
    expected_len: usize,
    expected_ver_type: u8,
    mac_offset: usize,
    key: &[u8; 32],
    domain: &[u8],
    direction: u8,
) -> Result<(), UdpProtoError> {
    ensure!(
        buf.len() == expected_len,
        UdpProtoError::InvalidLength {
            expected: expected_len,
            actual: buf.len()
        }
    );
    let _ = UdpMsgKind::from_prefix(buf[0], buf[1])?;
    ensure!(
        buf[1] == expected_ver_type,
        UdpProtoError::UnknownMsgType { ver_type: buf[1] }
    );
    let expected = blake3::Hash::from_bytes(compute_mac32(key, domain, direction, &buf[..mac_offset]));
    let mut actual_bytes = [0u8; 32];
    actual_bytes.copy_from_slice(&buf[mac_offset..mac_offset + 32]);
    let actual = blake3::Hash::from_bytes(actual_bytes);
    ensure!(expected == actual, UdpProtoError::InvalidMac);
    Ok(())
}

fn encode_ping_pong(
    ver_type: u8,
    direction: u8,
    flags: u16,
    session_id: u32,
    ping_id: u64,
    key: &[u8; 32],
) -> [u8; PING_PONG_LEN] {
    let mut buf = [0u8; PING_PONG_LEN];
    buf[0] = UDP_MAGIC;
    buf[1] = ver_type;
    buf[2..4].copy_from_slice(&flags.to_be_bytes());
    buf[4..8].copy_from_slice(&session_id.to_be_bytes());
    buf[8..16].copy_from_slice(&ping_id.to_be_bytes());
    let mac = compute_mac32(key, DOMAIN_PING_PONG, direction, &buf[..16]);
    buf[16..32].copy_from_slice(&mac[..16]);
    buf
}

fn decode_ping_pong(
    buf: &[u8],
    expected_ver_type: u8,
    direction: u8,
    key: &[u8; 32],
) -> Result<(u16, u32, u64), UdpProtoError> {
    ensure!(
        buf.len() == PING_PONG_LEN,
        UdpProtoError::InvalidLength {
            expected: PING_PONG_LEN,
            actual: buf.len()
        }
    );
    let _ = UdpMsgKind::from_prefix(buf[0], buf[1])?;
    ensure!(
        buf[1] == expected_ver_type,
        UdpProtoError::UnknownMsgType { ver_type: buf[1] }
    );
    let expected = compute_mac32(key, DOMAIN_PING_PONG, direction, &buf[..16]);
    ensure!(
        ct_eq_16(&expected[..16], &buf[16..32]),
        UdpProtoError::InvalidMac
    );
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let session_id = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let ping_id = u64::from_be_bytes([
        buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
    ]);
    Ok((flags, session_id, ping_id))
}

fn ct_eq_16(a: &[u8], b: &[u8]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use iroh_base::SecretKey;
    use proptest::{collection::vec, prelude::*};
    use test_strategy::proptest;

    use super::*;

    #[test]
    fn data_header_roundtrip_and_rewrite_in_place() {
        let dst_key = SecretKey::from_bytes(&[1u8; 32]).public();
        let src_key = SecretKey::from_bytes(&[2u8; 32]).public();
        let hdr = UdpDataHeader {
            ecn: Some(noq_proto::EcnCodepoint::Ect0),
            flags: 0,
            session_id: 0x1122_3344,
            endpoint_id: dst_key,
        };
        let mut pkt = hdr.encode_packet(b"quic-datagram");
        assert_eq!(pkt.len(), DATA_HEADER_LEN + b"quic-datagram".len());

        let (decoded, payload) = UdpDataHeader::decode(&pkt).unwrap();
        assert_eq!(decoded, hdr);
        assert_eq!(payload, b"quic-datagram");

        rewrite_data_header_in_place(&mut pkt, 0x5566_7788, &src_key, true).unwrap();
        assert_eq!(pkt.len(), DATA_HEADER_LEN + b"quic-datagram".len());
        let (rewritten, payload2) = UdpDataHeader::decode(&pkt).unwrap();
        assert_eq!(rewritten.session_id, 0x5566_7788);
        assert_eq!(rewritten.endpoint_id, src_key);
        assert_eq!(rewritten.ecn, Some(noq_proto::EcnCodepoint::Ce));
        assert_eq!(payload2, b"quic-datagram");

        // None ECN must not be upgraded to CE on inbound CE.
        let mut none_ecn = UdpDataHeader {
            ecn: None,
            flags: 0,
            session_id: 1,
            endpoint_id: dst_key,
        }
        .encode_packet(b"x");
        rewrite_data_header_in_place(&mut none_ecn, 2, &src_key, true).unwrap();
        let (decoded_none, _) = UdpDataHeader::decode(&none_ecn).unwrap();
        assert_eq!(decoded_none.ecn, None);
    }

    #[test]
    fn control_frames_roundtrip_mac_tamper_and_reflection_protection() {
        let key = [0xABu8; 32];

        let req = UdpBindReq {
            flags: BIND_REQ_FLAG_REBIND,
            session_id: 42,
            client_nonce: 7,
        };
        let mut req_bytes = req.encode(&key);
        assert_eq!(
            peek_header(&req_bytes).unwrap(),
            (UdpMsgKind::BindReq, 42)
        );
        assert_eq!(UdpBindReq::decode_and_verify(&req_bytes, &key).unwrap(), req);
        // Tamper a single bit in MAC.
        req_bytes[47] ^= 0x01;
        assert!(matches!(
            UdpBindReq::decode_and_verify(&req_bytes, &key),
            Err(UdpProtoError::InvalidMac { .. })
        ));

        let chal = UdpBindChallenge {
            flags: 0,
            session_id: 42,
            echo_client_nonce: 7,
            server_token: 0xDEAD_BEEF_CAFE_BABE,
        };
        let chal_bytes = chal.encode(&key);
        assert_eq!(
            UdpBindChallenge::decode_and_verify(&chal_bytes, &key).unwrap(),
            chal
        );

        let conf = UdpBindConfirm {
            flags: 0,
            session_id: 42,
            server_token: chal.server_token,
        };
        let conf_bytes = conf.encode(&key);
        assert_eq!(
            UdpBindConfirm::decode_and_verify(&conf_bytes, &key).unwrap(),
            conf
        );
        // BindReq must not verify as BindConfirm even if ver_type byte is mutated.
        let mut spoofed_conf = req.encode(&key);
        spoofed_conf[1] = VER_TYPE_BIND_CONFIRM;
        assert!(matches!(
            UdpBindConfirm::decode_and_verify(&spoofed_conf, &key),
            Err(UdpProtoError::InvalidMac { .. })
        ));

        let ack = UdpBindAck {
            flags: BIND_ACK_FLAG_FASTPATH,
            session_id: 42,
            echo_token: chal.server_token,
        };
        let ack_bytes = ack.encode(&key);
        assert_eq!(
            UdpBindAck::decode_and_verify(&ack_bytes, &key).unwrap(),
            ack
        );

        let ping = UdpPing {
            flags: 0,
            session_id: 42,
            ping_id: 99,
        };
        let mut ping_bytes = ping.encode(&key);
        assert_eq!(UdpPing::decode_and_verify(&ping_bytes, &key).unwrap(), ping);
        // Ping reflected as Pong must fail MAC verification (different ver_type and direction).
        ping_bytes[1] = VER_TYPE_PONG;
        assert!(matches!(
            UdpPong::decode_and_verify(&ping_bytes, &key),
            Err(UdpProtoError::InvalidMac { .. })
        ));

        let pong = UdpPong {
            flags: PONG_FLAG_ADDR_MISMATCH,
            session_id: 42,
            ping_id: 99,
        };
        let pong_bytes = pong.encode(&key);
        assert_eq!(UdpPong::decode_and_verify(&pong_bytes, &key).unwrap(), pong);
    }

    #[test]
    fn empty_data_payload_rejected() {
        let dst = SecretKey::from_bytes(&[3u8; 32]).public();
        let pkt = UdpDataHeader {
            ecn: None,
            flags: 0,
            session_id: 1,
            endpoint_id: dst,
        }
        .encode_packet(b"");
        assert!(matches!(
            UdpDataHeader::decode(&pkt),
            Err(UdpProtoError::EmptyPayload { .. })
        ));
    }

    #[proptest]
    fn udp_decoders_never_panic(#[strategy(vec(any::<u8>(), 0..256))] bytes: Vec<u8>) {
        let key = [0x11u8; 32];
        let _ = peek_header(&bytes);
        let _ = UdpDataHeader::decode(&bytes);
        let _ = UdpBindReq::decode_and_verify(&bytes, &key);
        let _ = UdpBindChallenge::decode_and_verify(&bytes, &key);
        let _ = UdpBindConfirm::decode_and_verify(&bytes, &key);
        let _ = UdpBindAck::decode_and_verify(&bytes, &key);
        let _ = UdpPing::decode_and_verify(&bytes, &key);
        let _ = UdpPong::decode_and_verify(&bytes, &key);
    }
}
