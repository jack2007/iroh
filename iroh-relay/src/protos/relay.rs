//! This module implements the send/recv relaying protocol.
//!
//! Protocol flow:
//!  * server occasionally sends [`FrameType::Ping`]
//!  * client responds to any [`FrameType::Ping`] with a [`FrameType::Pong`]
//!  * clients sends [`FrameType::ClientToRelayDatagram`] or [`FrameType::ClientToRelayDatagramBatch`]
//!  * server then sends [`FrameType::RelayToClientDatagram`] or [`FrameType::RelayToClientDatagramBatch`] to recipient
//!  * server sends [`FrameType::EndpointGone`] when the other client disconnects

use std::{net::SocketAddr, num::NonZeroU16};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use iroh_base::{EndpointId, KeyParsingError};
use n0_error::{e, ensure, stack_error};
use n0_future::time::Duration;

use super::common::{FrameType, FrameTypeError};
use crate::{KeyCache, http::ProtocolVersion};

/// The maximum size of a packet sent over relay.
/// (This only includes the data bytes visible to the socket, not
/// including its on-wire framing overhead)
pub const MAX_PACKET_SIZE: usize = 64 * 1024;

/// The maximum frame size.
///
/// This is also the minimum burst size that a rate-limiter has to accept.
#[cfg(not(wasm_browser))]
pub(crate) const MAX_FRAME_SIZE: usize = 1024 * 1024;

/// Interval in which we ping the relay server to ensure the connection is alive.
///
/// The default QUIC max_idle_timeout is 30s, so setting that to half this time gives some
/// chance of recovering.
#[cfg(feature = "server")]
pub(crate) const PING_INTERVAL: Duration = Duration::from_secs(15);

/// The number of packets buffered for sending per client
#[cfg(feature = "server")]
pub const PER_CLIENT_SEND_QUEUE_DEPTH: usize = 512;

/// Protocol send errors.
#[stack_error(derive, add_meta, from_sources)]
#[allow(missing_docs)]
#[non_exhaustive]
pub enum Error {
    #[error("unexpected frame: got {got:?}, expected {expected:?}")]
    UnexpectedFrame { got: FrameType, expected: FrameType },
    #[error("Frame is too large, has {frame_len} bytes")]
    FrameTooLarge { frame_len: usize },
    #[error(transparent)]
    FrameTypeError { source: FrameTypeError },
    #[error("Invalid public key")]
    InvalidPublicKey { source: KeyParsingError },
    #[error("Invalid frame encoding")]
    InvalidFrame {},
    #[error("Invalid frame type: {frame_type:?}")]
    InvalidFrameType { frame_type: FrameType },
    #[error("Invalid protocol message encoding")]
    InvalidProtocolMessageEncoding {
        #[error(std_err)]
        source: std::str::Utf8Error,
    },
    #[error("Invalid control frame encoding")]
    InvalidControlFrame {
        #[error(std_err)]
        source: postcard::Error,
    },
    #[error("Received a frame not allowed in this protocol version.")]
    FrameNotAllowedInVersion,
    #[error("Too few bytes")]
    TooSmall {},
}

/// The messages that a relay sends to clients or the clients receive from the relay.
#[derive(Debug, Clone, PartialEq, Eq, strum::Display)]
#[non_exhaustive]
pub enum RelayToClientMsg {
    /// Represents datagrams sent from relays (originally sent to them by another client).
    Datagrams {
        /// The [`EndpointId`] of the original sender.
        remote_endpoint_id: EndpointId,
        /// The datagrams and related metadata.
        datagrams: Datagrams,
    },
    /// Indicates that the client identified by the underlying public key had previously sent you a
    /// packet but has now disconnected from the relay.
    EndpointGone(EndpointId),
    /// A one-way message from relay to client, declaring the connection health state.
    Status(Status),
    /// A one-way message from relay to client, advertising that the relay is restarting.
    Restarting {
        /// An advisory duration that the client should wait before attempting to reconnect.
        /// It might be zero. It exists for the relay to smear out the reconnects.
        reconnect_in: Duration,
        /// An advisory duration for how long the client should attempt to reconnect
        /// before giving up and proceeding with its normal connection failure logic. The interval
        /// between retries is undefined for now. A relay should not send a `try_for` duration more
        /// than a few seconds.
        try_for: Duration,
    },
    /// Request from the relay to reply to the
    /// other side with a [`ClientToRelayMsg::Pong`] with the given payload.
    Ping([u8; 8]),
    /// Reply to a [`ClientToRelayMsg::Ping`] from a client
    /// with the payload sent previously in the ping.
    Pong([u8; 8]),

    // -- Deprecated variants --
    // We don't use `#[deprecated]` because this would throw warnings for the derived serde impls.
    /// UDP data-plane configuration advertised by the relay server (`iroh-relay-v4`+).
    UdpSessionConfig(UdpSessionConfig),
    /// UDP data-plane session control directive from the relay server (`iroh-relay-v4`+).
    UdpSessionControl(UdpSessionControl),

    // -- Deprecated variants --
    /// Removed since relay-protocol-v2:
    /// A one-way message from relay to client, declaring the connection health state.
    ///
    /// Use [`Self::Status`] instead.
    Health {
        /// Description of why the connection is unhealthy.
        ///
        /// The default condition is healthy, so the relay doesn't broadcast a [`RelayToClientMsg::Health`]
        /// until a problem exists.
        problem: String,
    },
}

/// Hint describing where the client should send UDP data-plane traffic.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum UdpEndpointHint {
    /// Explicit list of UDP socket addresses advertised by the relay server.
    Explicit(Vec<SocketAddr>),
    /// Server explicitly declares that UDP terminates on the same host IP as the WebSocket
    /// connection, using the given UDP port.
    SameHostPort(u16),
}

/// Server-advertised UDP data-plane session credentials and parameters (`iroh-relay-v4`).
#[derive(derive_more::Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UdpSessionConfig {
    /// Optional UDP endpoint hint; `None` indicates UDP relaying is disabled on this node.
    pub udp_endpoint: Option<UdpEndpointHint>,
    /// Non-zero 32-bit session identifier unique to this relay connection.
    pub session_id: u32,
    /// Secret 256-bit key used to authenticate UDP control packets via BLAKE3 keyed MAC.
    #[debug("[redacted]")]
    pub session_key: [u8; 32],
    /// Maximum inner QUIC payload size in bytes allowed over UDP (excluding the 40-byte header).
    pub max_udp_payload: u16,
    /// Client UDP NAT keepalive interval in milliseconds.
    pub keepalive_interval_ms: u32,
    /// Server-side UDP binding inactivity TTL in milliseconds.
    pub session_ttl_ms: u32,
}

/// Control messages sent from the relay server to manage an active UDP session.
#[derive(derive_more::Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum UdpSessionControl {
    /// Rotate the UDP session identifier and MAC key without dropping the connection.
    RotateCredentials {
        /// New non-zero session identifier.
        session_id: u32,
        /// New 256-bit MAC key.
        #[debug("[redacted]")]
        session_key: [u8; 32],
    },
    /// Server observed valid session packets from an unexpected source address and requests
    /// the client to run a two-step rebind.
    RebindRequired,
    /// Server requests the client to temporarily fall back to WebSocket.
    SuspendUdp {
        /// Advisory backoff in milliseconds before re-probing UDP.
        retry_after_ms: u32,
    },
    /// Server allows the client to resume UDP probing.
    ResumeUdp,
    /// Placeholder for forward-compatibility with future control variants.
    Unknown(u32),
}

impl UdpSessionControl {
    /// Decodes a `postcard`-encoded control frame while ignoring unknown future variant tags.
    pub(crate) fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        let (tag, _rest) = postcard::take_from_bytes::<u32>(bytes)?;
        if tag <= 3 {
            postcard::from_bytes(bytes)
        } else {
            Ok(Self::Unknown(tag))
        }
    }
}

/// Client-to-server report of client-side UDP state transitions (`iroh-relay-v4`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub enum UdpStateReport {
    /// Client fell back to WebSocket; server should remove active UDP downlink forwarding.
    DegradedToWs,
    /// Placeholder for forward-compatibility with future report variants.
    Unknown(u32),
}

impl UdpStateReport {
    /// Decodes a `postcard`-encoded state report while ignoring unknown future variant tags.
    #[cfg(feature = "server")]
    pub(crate) fn from_postcard_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        let (tag, _rest) = postcard::take_from_bytes::<u32>(bytes)?;
        if tag == 0 {
            postcard::from_bytes(bytes)
        } else {
            Ok(Self::Unknown(tag))
        }
    }
}

/// One-way message from server to client indicating issues with the relay connection.
#[derive(Debug, Clone, PartialEq, Eq, derive_more::Display)]
#[non_exhaustive]
pub enum Status {
    /// The connection is healthy and recovered from previous problems.
    #[display("The connection is healthy and has recovered from previous problems")]
    Healthy,
    /// Another endpoint connected with the same endpoint id. No more messages will be received.
    #[display(
        "Another endpoint connected with the same endpoint id. No more messages will be received."
    )]
    SameEndpointIdConnected,
    /// The relay is rate-limiting traffic received from this endpoint.
    ///
    /// Sent once per connection when the relay first throttles reading from the client.
    #[display(
        "The relay is rate-limiting this endpoint; outbound relay traffic is being throttled. \
        Send less data over the relay, or, if you operate this relay, raise Limits::client_rx. \
        Read more about rate limiting at https://docs.iroh.computer/relays/rate-limiting"
    )]
    RateLimited,
    /// Placeholder for backwards-compatibility for future new health status variants.
    #[display("Unsupported health message ({_0})")]
    Unknown(u8),
}

impl Status {
    #[cfg(feature = "server")]
    fn write_to<O: BufMut>(&self, mut dst: O) -> O {
        match self {
            Status::Healthy => dst.put_u8(0),
            Status::SameEndpointIdConnected => dst.put_u8(1),
            Status::RateLimited => dst.put_u8(2),
            Status::Unknown(discriminant) => dst.put_u8(*discriminant),
        }
        dst
    }

    #[cfg(feature = "server")]
    fn encoded_len(&self) -> usize {
        1
    }

    fn from_bytes(mut bytes: Bytes) -> Result<Self, Error> {
        ensure!(!bytes.is_empty(), Error::InvalidFrame);
        let discriminant = bytes.get_u8();
        match discriminant {
            0 => Ok(Self::Healthy),
            1 => Ok(Self::SameEndpointIdConnected),
            2 => Ok(Self::RateLimited),
            n => Ok(Self::Unknown(n)),
        }
    }
}

/// Messages that clients send to relays.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClientToRelayMsg {
    /// Request from the client to the server to reply to the
    /// other side with a [`RelayToClientMsg::Pong`] with the given payload.
    Ping([u8; 8]),
    /// Reply to a [`RelayToClientMsg::Ping`] from a server
    /// with the payload sent previously in the ping.
    Pong([u8; 8]),
    /// Request from the client to relay datagrams to given remote endpoint.
    Datagrams {
        /// The remote endpoint to relay to.
        dst_endpoint_id: EndpointId,
        /// The datagrams and related metadata to relay.
        datagrams: Datagrams,
    },
    /// Report client-side UDP state transitions to the relay server (`iroh-relay-v4`).
    UdpStateReport(UdpStateReport),
}

fn postcard_encoded_len<T: serde::Serialize>(val: &T) -> usize {
    struct CountWriter(usize);
    impl std::io::Write for CountWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len();
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = CountWriter(0);
    let _ = postcard::to_io(val, &mut counter);
    counter.0
}

/// One or multiple datagrams being transferred via the relay.
///
/// This type is modeled after [`noq_proto::Transmit`]
/// (or even more similarly `noq_udp::Transmit`, but we don't depend on that library here).
#[derive(derive_more::Debug, Clone, PartialEq, Eq)]
pub struct Datagrams {
    /// Explicit congestion notification bits
    pub ecn: Option<noq_proto::EcnCodepoint>,
    /// The segment size if this transmission contains multiple datagrams.
    /// This is `None` if the transmit only contains a single datagram
    pub segment_size: Option<NonZeroU16>,
    /// The contents of the datagram(s)
    #[debug(skip)]
    pub contents: Bytes,
}

impl<T: AsRef<[u8]>> From<T> for Datagrams {
    fn from(bytes: T) -> Self {
        Self {
            ecn: None,
            segment_size: None,
            contents: Bytes::copy_from_slice(bytes.as_ref()),
        }
    }
}

impl Datagrams {
    /// Splits the current datagram into at maximum `num_segments` segments, returning
    /// the batch with at most `num_segments` and leaving only the rest in `self`.
    ///
    /// Calling this on a datagram batch that only contains a single datagram (`segment_size == None`)
    /// will result in returning essentially a clone of `self`, while making `self` empty afterwards.
    ///
    /// Calling this on a datagram batch with e.g. 15 datagrams with `num_segments == 10` will
    /// result in returning a datagram batch that contains the first 10 datagrams and leave `self`
    /// containing the remaining 5 datagrams.
    ///
    /// Calling this on a datagram batch with less than `num_segments` datagrams will result in
    /// making `self` empty and returning essentially a clone of `self`.
    pub fn take_segments(&mut self, num_segments: usize) -> Datagrams {
        let Some(segment_size) = self.segment_size else {
            let contents = std::mem::take(&mut self.contents);
            return Datagrams {
                ecn: self.ecn,
                segment_size: None,
                contents,
            };
        };

        let usize_segment_size = usize::from(u16::from(segment_size));
        let max_content_len = num_segments * usize_segment_size;
        let contents = self
            .contents
            .split_to(std::cmp::min(max_content_len, self.contents.len()));

        let is_datagram_batch = num_segments > 1 && usize_segment_size < contents.len();

        // If this left our batch with only one more datagram, then remove the segment size
        // to uphold the invariant that single-datagram batches don't have a segment size set.
        if self.contents.len() <= usize_segment_size {
            self.segment_size = None;
        }

        Datagrams {
            ecn: self.ecn,
            segment_size: is_datagram_batch.then_some(segment_size),
            contents,
        }
    }

    fn write_to<O: BufMut>(&self, mut dst: O) -> O {
        let ecn = self.ecn.map_or(0, |ecn| ecn as u8);
        dst.put_u8(ecn);
        if let Some(segment_size) = self.segment_size {
            dst.put_u16(segment_size.into());
        }
        dst.put(self.contents.as_ref());
        dst
    }

    fn encoded_len(&self) -> usize {
        1 // ECN byte
        + self.segment_size.map_or(0, |_| 2) // segment size, when None, then a packed representation is assumed
        + self.contents.len()
    }

    #[allow(clippy::len_zero, clippy::result_large_err)]
    fn from_bytes(mut bytes: Bytes, is_batch: bool) -> Result<Self, Error> {
        if is_batch {
            // 1 bytes ECN, 2 bytes segment size
            ensure!(bytes.len() >= 3, Error::InvalidFrame);
        } else {
            ensure!(bytes.len() >= 1, Error::InvalidFrame);
        }

        let ecn_byte = bytes.get_u8();
        let ecn = noq_proto::EcnCodepoint::from_bits(ecn_byte);

        let segment_size = if is_batch {
            let segment_size = bytes.get_u16(); // length checked above
            NonZeroU16::new(segment_size)
        } else {
            None
        };

        Ok(Self {
            ecn,
            segment_size,
            contents: bytes,
        })
    }
}

impl RelayToClientMsg {
    /// Returns this frame's corresponding frame type.
    pub fn typ(&self) -> FrameType {
        match self {
            Self::Datagrams { datagrams, .. } => {
                if datagrams.segment_size.is_some() {
                    FrameType::RelayToClientDatagramBatch
                } else {
                    FrameType::RelayToClientDatagram
                }
            }
            Self::EndpointGone { .. } => FrameType::EndpointGone,
            Self::Ping { .. } => FrameType::Ping,
            Self::Pong { .. } => FrameType::Pong,
            Self::Status { .. } => FrameType::Status,
            Self::Restarting { .. } => FrameType::Restarting,
            Self::UdpSessionConfig(_) => FrameType::UdpSessionConfig,
            Self::UdpSessionControl(_) => FrameType::UdpSessionControl,
            Self::Health { .. } => FrameType::Health,
        }
    }

    #[cfg(feature = "server")]
    pub(crate) fn to_bytes(&self) -> BytesMut {
        self.write_to(BytesMut::with_capacity(self.encoded_len()))
    }

    /// Encodes this frame for sending over websockets.
    ///
    /// Specifically meant for being put into a binary websocket message frame.
    #[cfg(feature = "server")]
    pub(crate) fn write_to<O: BufMut>(&self, mut dst: O) -> O {
        dst = self.typ().write_to(dst);
        match self {
            Self::Datagrams {
                remote_endpoint_id,
                datagrams,
            } => {
                dst.put(remote_endpoint_id.as_ref());
                dst = datagrams.write_to(dst);
            }
            Self::EndpointGone(endpoint_id) => {
                dst.put(endpoint_id.as_ref());
            }
            Self::Ping(data) => {
                dst.put(&data[..]);
            }
            Self::Pong(data) => {
                dst.put(&data[..]);
            }
            Self::Health { problem } => {
                dst.put(problem.as_ref());
            }
            Self::Restarting {
                reconnect_in,
                try_for,
            } => {
                dst.put_u32(reconnect_in.as_millis() as u32);
                dst.put_u32(try_for.as_millis() as u32);
            }
            Self::Status(status) => {
                dst = status.write_to(dst);
            }
            Self::UdpSessionConfig(cfg) => {
                dst = postcard::to_io(cfg, dst.writer())
                    .expect("postcard serialization to BufMut never fails")
                    .into_inner();
            }
            Self::UdpSessionControl(ctrl) => {
                dst = match ctrl {
                    UdpSessionControl::Unknown(tag) => postcard::to_io(tag, dst.writer()),
                    known => postcard::to_io(known, dst.writer()),
                }
                .expect("postcard serialization to BufMut never fails")
                .into_inner();
            }
        }
        dst
    }

    #[cfg(feature = "server")]
    pub(crate) fn encoded_len(&self) -> usize {
        let payload_len = match self {
            Self::Datagrams { datagrams, .. } => {
                32 // endpointid
                + datagrams.encoded_len()
            }
            Self::EndpointGone(_) => 32,
            Self::Ping(_) | Self::Pong(_) => 8,
            Self::Status(status) => status.encoded_len(),
            Self::Restarting { .. } => {
                4 // u32
                + 4 // u32
            }
            Self::Health { problem } => problem.len(),
            Self::UdpSessionConfig(cfg) => postcard_encoded_len(cfg),
            Self::UdpSessionControl(UdpSessionControl::Unknown(tag)) => postcard_encoded_len(tag),
            Self::UdpSessionControl(ctrl) => postcard_encoded_len(ctrl),
        };
        self.typ().encoded_len() + payload_len
    }

    /// Tries to decode a frame received over websockets.
    ///
    /// Specifically, bytes received from a binary websocket message frame.
    ///
    /// `protocol_version` is the negotiated protocol version for this connection.
    #[allow(clippy::result_large_err)]
    pub(crate) fn from_bytes(
        mut content: Bytes,
        cache: &KeyCache,
        protocol_version: ProtocolVersion,
    ) -> Result<Self, Error> {
        let frame_type = FrameType::from_bytes(&mut content)?;
        let frame_len = content.len();
        ensure!(
            frame_len <= MAX_PACKET_SIZE,
            Error::FrameTooLarge { frame_len }
        );

        let res = match frame_type {
            FrameType::RelayToClientDatagram | FrameType::RelayToClientDatagramBatch => {
                ensure!(content.len() >= EndpointId::LENGTH, Error::InvalidFrame);

                let remote_endpoint_id = cache.key_from_slice(&content[..EndpointId::LENGTH])?;
                let datagrams = Datagrams::from_bytes(
                    content.slice(EndpointId::LENGTH..),
                    frame_type == FrameType::RelayToClientDatagramBatch,
                )?;
                Self::Datagrams {
                    remote_endpoint_id,
                    datagrams,
                }
            }
            FrameType::EndpointGone => {
                ensure!(content.len() == EndpointId::LENGTH, Error::InvalidFrame);
                let endpoint_id = cache.key_from_slice(content.as_ref())?;
                Self::EndpointGone(endpoint_id)
            }
            FrameType::Ping => {
                ensure!(content.len() == 8, Error::InvalidFrame);
                let mut data = [0u8; 8];
                data.copy_from_slice(&content[..8]);
                Self::Ping(data)
            }
            FrameType::Pong => {
                ensure!(content.len() == 8, Error::InvalidFrame);
                let mut data = [0u8; 8];
                data.copy_from_slice(&content[..8]);
                Self::Pong(data)
            }
            FrameType::Health => {
                ensure!(
                    protocol_version == ProtocolVersion::V1,
                    Error::FrameNotAllowedInVersion
                );
                let problem = std::str::from_utf8(&content)?.to_owned();
                Self::Health { problem }
            }
            FrameType::Restarting => {
                ensure!(content.len() == 4 + 4, Error::InvalidFrame);
                let reconnect_in = u32::from_be_bytes(
                    content[..4]
                        .try_into()
                        .map_err(|_| e!(Error::InvalidFrame))?,
                );
                let try_for = u32::from_be_bytes(
                    content[4..]
                        .try_into()
                        .map_err(|_| e!(Error::InvalidFrame))?,
                );
                let reconnect_in = Duration::from_millis(reconnect_in as u64);
                let try_for = Duration::from_millis(try_for as u64);
                Self::Restarting {
                    reconnect_in,
                    try_for,
                }
            }
            FrameType::Status => {
                ensure!(
                    protocol_version >= ProtocolVersion::V2,
                    Error::FrameNotAllowedInVersion
                );
                let status = Status::from_bytes(content)?;
                Self::Status(status)
            }
            FrameType::UdpSessionConfig => {
                ensure!(
                    protocol_version >= ProtocolVersion::V4,
                    Error::FrameNotAllowedInVersion
                );
                let cfg: UdpSessionConfig = postcard::from_bytes(&content)?;
                Self::UdpSessionConfig(cfg)
            }
            FrameType::UdpSessionControl => {
                ensure!(
                    protocol_version >= ProtocolVersion::V4,
                    Error::FrameNotAllowedInVersion
                );
                let ctrl = UdpSessionControl::from_postcard_bytes(&content)?;
                Self::UdpSessionControl(ctrl)
            }
            _ => {
                return Err(e!(Error::InvalidFrameType { frame_type }));
            }
        };
        Ok(res)
    }
}

impl ClientToRelayMsg {
    pub(crate) fn typ(&self) -> FrameType {
        match self {
            Self::Datagrams { datagrams, .. } => {
                if datagrams.segment_size.is_some() {
                    FrameType::ClientToRelayDatagramBatch
                } else {
                    FrameType::ClientToRelayDatagram
                }
            }
            Self::Ping { .. } => FrameType::Ping,
            Self::Pong { .. } => FrameType::Pong,
            Self::UdpStateReport(_) => FrameType::UdpStateReport,
        }
    }

    pub(crate) fn to_bytes(&self) -> BytesMut {
        self.write_to(BytesMut::with_capacity(self.encoded_len()))
    }

    /// Encodes this frame for sending over websockets.
    ///
    /// Specifically meant for being put into a binary websocket message frame.
    pub(crate) fn write_to<O: BufMut>(&self, mut dst: O) -> O {
        dst = self.typ().write_to(dst);
        match self {
            Self::Datagrams {
                dst_endpoint_id,
                datagrams,
            } => {
                dst.put(dst_endpoint_id.as_ref());
                dst = datagrams.write_to(dst);
            }
            Self::Ping(data) => {
                dst.put(&data[..]);
            }
            Self::Pong(data) => {
                dst.put(&data[..]);
            }
            Self::UdpStateReport(report) => {
                dst = match report {
                    UdpStateReport::Unknown(tag) => postcard::to_io(tag, dst.writer()),
                    known => postcard::to_io(known, dst.writer()),
                }
                .expect("postcard serialization to BufMut never fails")
                .into_inner();
            }
        }
        dst
    }

    pub(crate) fn encoded_len(&self) -> usize {
        let payload_len = match self {
            Self::Ping(_) | Self::Pong(_) => 8,
            Self::Datagrams { datagrams, .. } => {
                32 // endpoint id
                + datagrams.encoded_len()
            }
            Self::UdpStateReport(UdpStateReport::Unknown(tag)) => postcard_encoded_len(tag),
            Self::UdpStateReport(report) => postcard_encoded_len(report),
        };
        self.typ().encoded_len() + payload_len
    }

    /// Tries to decode a frame received over websockets.
    ///
    /// Specifically, bytes received from a binary websocket message frame.
    #[allow(clippy::result_large_err)]
    #[cfg(feature = "server")]
    pub(crate) fn from_bytes(mut content: Bytes, cache: &KeyCache) -> Result<Self, Error> {
        // Check the full frame, including the frame type, so that the limit matches
        // `encoded_len()` as checked by the client and by the server when forwarding.
        let frame_len = content.len();
        ensure!(
            frame_len <= MAX_PACKET_SIZE,
            Error::FrameTooLarge { frame_len }
        );
        let frame_type = FrameType::from_bytes(&mut content)?;

        let res = match frame_type {
            FrameType::ClientToRelayDatagram | FrameType::ClientToRelayDatagramBatch => {
                ensure!(content.len() >= EndpointId::LENGTH, Error::InvalidFrame);

                let dst_endpoint_id = cache.key_from_slice(&content[..EndpointId::LENGTH])?;
                let datagrams = Datagrams::from_bytes(
                    content.slice(EndpointId::LENGTH..),
                    frame_type == FrameType::ClientToRelayDatagramBatch,
                )?;
                Self::Datagrams {
                    dst_endpoint_id,
                    datagrams,
                }
            }
            FrameType::Ping => {
                ensure!(content.len() == 8, Error::InvalidFrame);
                let mut data = [0u8; 8];
                data.copy_from_slice(&content[..8]);
                Self::Ping(data)
            }
            FrameType::Pong => {
                ensure!(content.len() == 8, Error::InvalidFrame);
                let mut data = [0u8; 8];
                data.copy_from_slice(&content[..8]);
                Self::Pong(data)
            }
            FrameType::UdpStateReport => {
                let report = UdpStateReport::from_postcard_bytes(&content)?;
                Self::UdpStateReport(report)
            }
            _ => {
                return Err(e!(Error::InvalidFrameType { frame_type }));
            }
        };
        Ok(res)
    }
}

/// Fuzzing helper exercising V1-V4 relay frame decoders and roundtrip serialization.
#[cfg(all(feature = "server", feature = "test-utils"))]
#[doc(hidden)]
pub fn fuzz_decode_v4_frames(data: &[u8]) {
    let cache = KeyCache::new(0);
    let bytes = Bytes::copy_from_slice(data);
    for ver in ProtocolVersion::ALL {
        if let Ok(msg) = RelayToClientMsg::from_bytes(bytes.clone(), &cache, *ver) {
            let expected_len = msg.encoded_len();
            let encoded = msg.write_to(BytesMut::with_capacity(expected_len));
            assert_eq!(encoded.len(), expected_len);
            if encoded.len() <= MAX_PACKET_SIZE {
                let redecoded = RelayToClientMsg::from_bytes(encoded.freeze(), &cache, *ver);
                assert!(redecoded.is_ok());
            }
        }
    }
    if let Ok(msg) = ClientToRelayMsg::from_bytes(bytes, &cache) {
        let expected_len = msg.encoded_len();
        let encoded = msg.to_bytes();
        assert_eq!(encoded.len(), expected_len);
        if encoded.len() <= MAX_PACKET_SIZE {
            let redecoded = ClientToRelayMsg::from_bytes(encoded.freeze(), &cache);
            assert!(redecoded.is_ok());
        }
    }
    let _ = UdpSessionControl::from_postcard_bytes(data);
    let _ = UdpStateReport::from_postcard_bytes(data);
}

#[cfg(test)]
#[cfg(feature = "server")]
mod tests {
    use data_encoding::HEXLOWER;
    use iroh_base::SecretKey;
    use n0_error::Result;

    use super::*;

    fn check_expected_bytes(frames: Vec<(Vec<u8>, &str)>) {
        for (bytes, expected_hex) in frames {
            let stripped: Vec<u8> = expected_hex
                .chars()
                .filter_map(|s| {
                    if s.is_ascii_whitespace() {
                        None
                    } else {
                        Some(s as u8)
                    }
                })
                .collect();
            let expected_bytes = HEXLOWER.decode(&stripped).unwrap();
            assert_eq!(HEXLOWER.encode(&bytes), HEXLOWER.encode(&expected_bytes));
        }
    }

    #[test]
    fn test_relay_client_frames_snapshot() -> Result {
        let client_key = SecretKey::from_bytes(&[42u8; 32]);

        check_expected_bytes(vec![
            (
                RelayToClientMsg::Health {
                    problem: "Hello? Yes this is dog.".into(),
                }
                .write_to(Vec::new()),
                "0b 48 65 6c 6c 6f 3f 20 59 65 73 20 74 68 69 73
                20 69 73 20 64 6f 67 2e",
            ),
            (
                RelayToClientMsg::EndpointGone(client_key.public()).write_to(Vec::new()),
                "08 19 7f 6b 23 e1 6c 85 32 c6 ab c8 38 fa cd 5e
                a7 89 be 0c 76 b2 92 03 34 03 9b fa 8b 3d 36 8d
                61",
            ),
            (
                RelayToClientMsg::Ping([42u8; 8]).write_to(Vec::new()),
                "09 2a 2a 2a 2a 2a 2a 2a 2a",
            ),
            (
                RelayToClientMsg::Pong([42u8; 8]).write_to(Vec::new()),
                "0a 2a 2a 2a 2a 2a 2a 2a 2a",
            ),
            (
                RelayToClientMsg::Datagrams {
                    remote_endpoint_id: client_key.public(),
                    datagrams: Datagrams {
                        ecn: Some(noq::EcnCodepoint::Ce),
                        segment_size: NonZeroU16::new(6),
                        contents: "Hello World!".into(),
                    },
                }
                .write_to(Vec::new()),
                // frame type
                // public key first 16 bytes
                // public key second 16 bytes
                // ECN byte
                // segment size
                // hello world contents bytes
                "07
                19 7f 6b 23 e1 6c 85 32 c6 ab c8 38 fa cd 5e a7
                89 be 0c 76 b2 92 03 34 03 9b fa 8b 3d 36 8d 61
                03
                00 06
                48 65 6c 6c 6f 20 57 6f 72 6c 64 21",
            ),
            (
                RelayToClientMsg::Datagrams {
                    remote_endpoint_id: client_key.public(),
                    datagrams: Datagrams {
                        ecn: Some(noq::EcnCodepoint::Ce),
                        segment_size: None,
                        contents: "Hello World!".into(),
                    },
                }
                .write_to(Vec::new()),
                // frame type
                // public key first 16 bytes
                // public key second 16 bytes
                // ECN byte
                // hello world contents bytes
                "06
                19 7f 6b 23 e1 6c 85 32 c6 ab c8 38 fa cd 5e a7
                89 be 0c 76 b2 92 03 34 03 9b fa 8b 3d 36 8d 61
                03
                48 65 6c 6c 6f 20 57 6f 72 6c 64 21",
            ),
            (
                RelayToClientMsg::Restarting {
                    reconnect_in: Duration::from_millis(10),
                    try_for: Duration::from_millis(20),
                }
                .write_to(Vec::new()),
                "0c 00 00 00 0a 00 00 00 14",
            ),
            (
                RelayToClientMsg::Status(Status::SameEndpointIdConnected).write_to(Vec::new()),
                "0d 01",
            ),
            (
                RelayToClientMsg::Status(Status::RateLimited).write_to(Vec::new()),
                "0d 02",
            ),
        ]);

        Ok(())
    }

    #[test]
    fn test_client_relay_frames_snapshot() -> Result {
        let client_key = SecretKey::from_bytes(&[42u8; 32]);

        check_expected_bytes(vec![
            (
                ClientToRelayMsg::Ping([42u8; 8]).write_to(Vec::new()),
                "09 2a 2a 2a 2a 2a 2a 2a 2a",
            ),
            (
                ClientToRelayMsg::Pong([42u8; 8]).write_to(Vec::new()),
                "0a 2a 2a 2a 2a 2a 2a 2a 2a",
            ),
            (
                ClientToRelayMsg::Datagrams {
                    dst_endpoint_id: client_key.public(),
                    datagrams: Datagrams {
                        ecn: Some(noq::EcnCodepoint::Ce),
                        segment_size: NonZeroU16::new(6),
                        contents: "Hello World!".into(),
                    },
                }
                .write_to(Vec::new()),
                // frame type
                // public key first 16 bytes
                // public key second 16 bytes
                // ECN byte
                // Segment size
                // hello world contents
                "05
                19 7f 6b 23 e1 6c 85 32 c6 ab c8 38 fa cd 5e a7
                89 be 0c 76 b2 92 03 34 03 9b fa 8b 3d 36 8d 61
                03
                00 06
                48 65 6c 6c 6f 20 57 6f 72 6c 64 21",
            ),
            (
                ClientToRelayMsg::Datagrams {
                    dst_endpoint_id: client_key.public(),
                    datagrams: Datagrams {
                        ecn: Some(noq::EcnCodepoint::Ce),
                        segment_size: None,
                        contents: "Hello World!".into(),
                    },
                }
                .write_to(Vec::new()),
                // frame type
                // public key first 16 bytes
                // public key second 16 bytes
                // ECN byte
                // hello world contents
                "04
                19 7f 6b 23 e1 6c 85 32 c6 ab c8 38 fa cd 5e a7
                89 be 0c 76 b2 92 03 34 03 9b fa 8b 3d 36 8d 61
                03
                48 65 6c 6c 6f 20 57 6f 72 6c 64 21",
            ),
        ]);

        Ok(())
    }

    /// A datagram frame must contain at least an EndpointId (32 bytes) after
    /// the frame type. A frame consisting only of the frame type byte used to
    /// panic when slicing the destination endpoint id.
    #[test]
    fn regression_client_to_relay_undersized_datagram_rejected() {
        for frame_type in [
            FrameType::ClientToRelayDatagram,
            FrameType::ClientToRelayDatagramBatch,
        ] {
            let encoded = frame_type.write_to(BytesMut::new()).freeze();
            let result = ClientToRelayMsg::from_bytes(encoded, &KeyCache::test());
            assert!(
                matches!(result, Err(Error::InvalidFrame { .. })),
                "expected InvalidFrame for {:?}, got {:?}",
                frame_type,
                result
            );
        }
    }

    /// A frame may be at most `MAX_PACKET_SIZE` bytes including its frame type, which is
    /// the same limit that applies when a frame is encoded.
    #[test]
    fn client_to_relay_frame_size_limit() {
        let dst = SecretKey::from_bytes(&[1u8; 32]).public();
        for frame_type in [
            FrameType::ClientToRelayDatagram,
            FrameType::ClientToRelayDatagramBatch,
        ] {
            let frame_of_len = |len: usize| {
                let mut buf = frame_type.write_to(BytesMut::with_capacity(len));
                buf.put(dst.as_ref());
                buf.put_u8(0); // ECN
                if frame_type == FrameType::ClientToRelayDatagramBatch {
                    buf.put_u16(1200); // segment size
                }
                buf.resize(len, 0);
                buf.freeze()
            };

            let result =
                ClientToRelayMsg::from_bytes(frame_of_len(MAX_PACKET_SIZE), &KeyCache::test());
            match result {
                Ok(msg) => assert_eq!(msg.encoded_len(), MAX_PACKET_SIZE),
                Err(err) => panic!("expected {frame_type:?} to be accepted, got {err:?}"),
            }

            let result =
                ClientToRelayMsg::from_bytes(frame_of_len(MAX_PACKET_SIZE + 1), &KeyCache::test());
            assert!(
                matches!(result, Err(Error::FrameTooLarge { .. })),
                "expected FrameTooLarge for {frame_type:?}, got {result:?}"
            );
        }
    }
}

#[cfg(all(test, feature = "server"))]
mod proptests {
    use iroh_base::SecretKey;
    use proptest::{collection::vec, prelude::*};
    use test_strategy::proptest;

    use super::*;

    fn secret_key() -> impl Strategy<Value = SecretKey> {
        prop::array::uniform32(any::<u8>()).prop_map(SecretKey::from)
    }

    fn key() -> impl Strategy<Value = EndpointId> {
        secret_key().prop_map(|key| key.public())
    }

    fn ecn() -> impl Strategy<Value = Option<noq_proto::EcnCodepoint>> {
        (0..=3).prop_map(|n| match n {
            1 => Some(noq_proto::EcnCodepoint::Ce),
            2 => Some(noq_proto::EcnCodepoint::Ect0),
            3 => Some(noq_proto::EcnCodepoint::Ect1),
            _ => None,
        })
    }

    fn datagrams() -> impl Strategy<Value = Datagrams> {
        // The max payload size (conservatively, since with segment_size = 0 we'd have slightly more space)
        const MAX_PAYLOAD_SIZE: usize = MAX_PACKET_SIZE - EndpointId::LENGTH - 1 /* ECN bytes */ - 2 /* segment size */;
        (
            ecn(),
            prop::option::of(MAX_PAYLOAD_SIZE / 20..MAX_PAYLOAD_SIZE),
            vec(any::<u8>(), 0..MAX_PAYLOAD_SIZE),
        )
            .prop_map(|(ecn, segment_size, data)| Datagrams {
                ecn,
                segment_size: segment_size
                    .map(|ss| std::cmp::min(data.len(), ss) as u16)
                    .and_then(NonZeroU16::new),
                contents: Bytes::from(data),
            })
    }

    /// Generates a random valid frame
    fn relay_client_frame() -> impl Strategy<Value = RelayToClientMsg> {
        let recv_packet = (key(), datagrams()).prop_map(|(remote_endpoint_id, datagrams)| {
            RelayToClientMsg::Datagrams {
                remote_endpoint_id,
                datagrams,
            }
        });
        let endpoint_gone = key().prop_map(RelayToClientMsg::EndpointGone);
        let ping = prop::array::uniform8(any::<u8>()).prop_map(RelayToClientMsg::Ping);
        let pong = prop::array::uniform8(any::<u8>()).prop_map(RelayToClientMsg::Pong);
        let v1health = ".{0,65536}"
            .prop_filter("exceeds MAX_PACKET_SIZE", |s| {
                s.len() < MAX_PACKET_SIZE // a single unicode character can match a regex "." but take up multiple bytes
            })
            .prop_map(|problem| RelayToClientMsg::Health { problem });
        let health = prop_oneof![
            Just(Status::Healthy),
            Just(Status::SameEndpointIdConnected),
            Just(Status::RateLimited),
        ]
        .prop_map(RelayToClientMsg::Status);
        let restarting = (any::<u32>(), any::<u32>()).prop_map(|(reconnect_in, try_for)| {
            RelayToClientMsg::Restarting {
                reconnect_in: Duration::from_millis(reconnect_in.into()),
                try_for: Duration::from_millis(try_for.into()),
            }
        });
        let socket_addr = prop_oneof![
            (any::<std::net::Ipv4Addr>(), any::<u16>())
                .prop_map(|(ip, port)| SocketAddr::from((ip, port))),
            (any::<std::net::Ipv6Addr>(), any::<u16>())
                .prop_map(|(ip, port)| SocketAddr::from((ip, port))),
        ];
        let udp_endpoint = prop_oneof![
            Just(None),
            vec(socket_addr, 0..4).prop_map(|v| Some(UdpEndpointHint::Explicit(v))),
            any::<u16>().prop_map(|p| Some(UdpEndpointHint::SameHostPort(p))),
        ];
        let udp_session_config = (
            udp_endpoint,
            any::<u32>(),
            prop::array::uniform32(any::<u8>()),
            any::<u16>(),
            any::<u32>(),
            any::<u32>(),
        )
            .prop_map(
                |(
                    udp_endpoint,
                    session_id,
                    session_key,
                    max_udp_payload,
                    keepalive_interval_ms,
                    session_ttl_ms,
                )| {
                    RelayToClientMsg::UdpSessionConfig(UdpSessionConfig {
                        udp_endpoint,
                        session_id,
                        session_key,
                        max_udp_payload,
                        keepalive_interval_ms,
                        session_ttl_ms,
                    })
                },
            );
        let udp_session_control = prop_oneof![
            (any::<u32>(), prop::array::uniform32(any::<u8>())).prop_map(
                |(session_id, session_key)| UdpSessionControl::RotateCredentials {
                    session_id,
                    session_key
                }
            ),
            Just(UdpSessionControl::RebindRequired),
            any::<u32>().prop_map(|retry_after_ms| UdpSessionControl::SuspendUdp { retry_after_ms }),
            Just(UdpSessionControl::ResumeUdp),
        ]
        .prop_map(RelayToClientMsg::UdpSessionControl);
        prop_oneof![
            recv_packet,
            endpoint_gone,
            ping,
            pong,
            v1health,
            restarting,
            health,
            udp_session_config,
            udp_session_control,
        ]
        .boxed()
    }

    fn client_relay_frame() -> impl Strategy<Value = ClientToRelayMsg> {
        let send_packet = (key(), datagrams()).prop_map(|(dst_endpoint_id, datagrams)| {
            ClientToRelayMsg::Datagrams {
                dst_endpoint_id,
                datagrams,
            }
        });
        let ping = prop::array::uniform8(any::<u8>()).prop_map(ClientToRelayMsg::Ping);
        let pong = prop::array::uniform8(any::<u8>()).prop_map(ClientToRelayMsg::Pong);
        let udp_state_report = Just(ClientToRelayMsg::UdpStateReport(UdpStateReport::DegradedToWs));
        prop_oneof![send_packet, ping, pong, udp_state_report]
    }

    /// The earliest protocol version in which `frame` is allowed.
    fn allowed_version(frame: &RelayToClientMsg) -> ProtocolVersion {
        match frame {
            RelayToClientMsg::Health { .. } => ProtocolVersion::V1,
            RelayToClientMsg::UdpSessionConfig(_) | RelayToClientMsg::UdpSessionControl(_) => {
                ProtocolVersion::V4
            }
            _ => ProtocolVersion::V2,
        }
    }

    #[test]
    fn v1health_rejected_in_v2() {
        let frame = RelayToClientMsg::Health {
            problem: "test".into(),
        };
        let encoded = frame.to_bytes().freeze();
        let result = RelayToClientMsg::from_bytes(encoded, &KeyCache::test(), ProtocolVersion::V2);
        assert!(matches!(
            result,
            Err(Error::FrameNotAllowedInVersion { .. })
        ));
    }

    #[test]
    fn status_rejected_in_v1() {
        let frame = RelayToClientMsg::Status(Status::SameEndpointIdConnected);
        let encoded = frame.to_bytes().freeze();
        let result = RelayToClientMsg::from_bytes(encoded, &KeyCache::test(), ProtocolVersion::V1);
        assert!(matches!(
            result,
            Err(Error::FrameNotAllowedInVersion { .. })
        ));
    }

    #[test]
    fn udp_control_frames_require_v4() {
        let cfg = RelayToClientMsg::UdpSessionConfig(UdpSessionConfig {
            udp_endpoint: Some(UdpEndpointHint::SameHostPort(3341)),
            session_id: 42,
            session_key: [7u8; 32],
            max_udp_payload: 1280,
            keepalive_interval_ms: 15_000,
            session_ttl_ms: 45_000,
        });
        let ctrl = RelayToClientMsg::UdpSessionControl(UdpSessionControl::RebindRequired);

        for frame in [cfg, ctrl] {
            let encoded = frame.to_bytes().freeze();
            for old_ver in [ProtocolVersion::V1, ProtocolVersion::V2, ProtocolVersion::V3] {
                let res =
                    RelayToClientMsg::from_bytes(encoded.clone(), &KeyCache::test(), old_ver);
                assert!(matches!(res, Err(Error::FrameNotAllowedInVersion { .. })));
            }
            let decoded =
                RelayToClientMsg::from_bytes(encoded, &KeyCache::test(), ProtocolVersion::V4)
                    .unwrap();
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn udp_control_unknown_variants_ignored() {
        let mut ctrl_buf = FrameType::UdpSessionControl.write_to(BytesMut::new());
        ctrl_buf.extend_from_slice(&[0x09, 0xAA, 0xBB]);
        let decoded_ctrl = RelayToClientMsg::from_bytes(
            ctrl_buf.freeze(),
            &KeyCache::test(),
            ProtocolVersion::V4,
        )
        .unwrap();
        assert_eq!(
            decoded_ctrl,
            RelayToClientMsg::UdpSessionControl(UdpSessionControl::Unknown(9))
        );

        // Truncated known variant (tag 0 = RotateCredentials) must still fail.
        let mut bad_ctrl = FrameType::UdpSessionControl.write_to(BytesMut::new());
        bad_ctrl.extend_from_slice(&[0x00, 0x01]);
        assert!(matches!(
            RelayToClientMsg::from_bytes(bad_ctrl.freeze(), &KeyCache::test(), ProtocolVersion::V4),
            Err(Error::InvalidControlFrame { .. })
        ));

        let mut report_buf = FrameType::UdpStateReport.write_to(BytesMut::new());
        report_buf.extend_from_slice(&[0x05, 0x11]);
        let decoded_report =
            ClientToRelayMsg::from_bytes(report_buf.freeze(), &KeyCache::test()).unwrap();
        assert_eq!(
            decoded_report,
            ClientToRelayMsg::UdpStateReport(UdpStateReport::Unknown(5))
        );

        let re_encoded_ctrl = decoded_ctrl.to_bytes().freeze();
        let re_decoded_ctrl =
            RelayToClientMsg::from_bytes(re_encoded_ctrl.clone(), &KeyCache::test(), ProtocolVersion::V4)
                .unwrap();
        assert_eq!(
            re_decoded_ctrl,
            RelayToClientMsg::UdpSessionControl(UdpSessionControl::Unknown(9))
        );
        assert_eq!(decoded_ctrl.encoded_len(), re_encoded_ctrl.len());

        let re_encoded_report = decoded_report.to_bytes().freeze();
        let re_decoded_report =
            ClientToRelayMsg::from_bytes(re_encoded_report.clone(), &KeyCache::test()).unwrap();
        assert_eq!(
            re_decoded_report,
            ClientToRelayMsg::UdpStateReport(UdpStateReport::Unknown(5))
        );
        assert_eq!(decoded_report.encoded_len(), re_encoded_report.len());
    }

    #[proptest]
    fn relay_client_frame_roundtrip(#[strategy(relay_client_frame())] frame: RelayToClientMsg) {
        let version = allowed_version(&frame);
        let encoded = frame.to_bytes().freeze();
        let decoded = RelayToClientMsg::from_bytes(encoded, &KeyCache::test(), version).unwrap();
        prop_assert_eq!(frame, decoded);
    }

    #[proptest]
    fn client_relay_frame_roundtrip(#[strategy(client_relay_frame())] frame: ClientToRelayMsg) {
        let encoded = frame.to_bytes().freeze();
        let decoded = ClientToRelayMsg::from_bytes(encoded, &KeyCache::test()).unwrap();
        prop_assert_eq!(frame, decoded);
    }

    #[proptest]
    fn relay_client_frame_encoded_len(#[strategy(relay_client_frame())] frame: RelayToClientMsg) {
        let claimed_encoded_len = frame.encoded_len();
        let actual_encoded_len = frame.to_bytes().len();
        prop_assert_eq!(claimed_encoded_len, actual_encoded_len);
    }

    #[proptest]
    fn client_relay_frame_encoded_len(#[strategy(client_relay_frame())] frame: ClientToRelayMsg) {
        let claimed_encoded_len = frame.encoded_len();
        let actual_encoded_len = frame.to_bytes().len();
        prop_assert_eq!(claimed_encoded_len, actual_encoded_len);
    }

    #[proptest]
    fn datagrams_encoded_len(#[strategy(datagrams())] datagrams: Datagrams) {
        let claimed_encoded_len = datagrams.encoded_len();
        let actual_encoded_len = datagrams.write_to(Vec::new()).len();
        prop_assert_eq!(claimed_encoded_len, actual_encoded_len);
    }

    const MAX_TEST_MSG_SIZE: usize = 100_000;

    fn perturb_encoding(
        inner: impl Strategy<Value = BytesMut> + Clone + 'static,
    ) -> impl Strategy<Value = Bytes> + 'static {
        #[derive(Debug, test_strategy::Arbitrary)]
        enum GenStrategy {
            ArbitraryBytes,
            FlipBits,
            Truncate,
        }

        any::<GenStrategy>().prop_ind_flat_map(move |strategy| match strategy {
            GenStrategy::ArbitraryBytes => vec(any::<u8>(), 0..MAX_TEST_MSG_SIZE)
                .prop_map(Bytes::from)
                .boxed(),
            GenStrategy::FlipBits => (vec(any::<u16>(), 0..20), any::<u8>(), inner.clone())
                .prop_map(|(byte_positions, mask, mut bytes)| {
                    let len = bytes.len();
                    for pos in byte_positions {
                        bytes[(pos as usize).min(len.saturating_sub(1))] ^= mask;
                    }
                    bytes.freeze()
                })
                .boxed(),
            GenStrategy::Truncate => (vec(any::<u16>(), 0..20), inner.clone())
                .prop_map(|(mut truncations, mut bytes)| {
                    truncations.sort();
                    let mut bytes_truncated = 0;
                    for [trunc_start, trunc_end] in truncations.as_chunks::<2>().0 {
                        let len = bytes.len();
                        let start = usize::from(*trunc_start).saturating_sub(bytes_truncated);
                        let end = usize::from(*trunc_end).saturating_sub(bytes_truncated);
                        let rest = bytes.split_off(end.min(len));
                        bytes.truncate(start.min(len));
                        bytes.extend_from_slice(&rest);
                        bytes_truncated += end - start;
                    }
                    bytes.freeze()
                })
                .boxed(),
        })
    }

    #[proptest]
    fn client_relay_frame_decode_no_panic(
        #[strategy(perturb_encoding(client_relay_frame().boxed().prop_map(|msg| msg.to_bytes())))]
        bytes: Bytes,
    ) {
        let _ = ClientToRelayMsg::from_bytes(bytes, &KeyCache::test()); // only assert no panic
    }

    #[proptest]
    fn relay_client_frame_decode_no_panic(
        #[strategy(perturb_encoding(relay_client_frame().boxed().prop_map(|msg| msg.to_bytes())))]
        bytes: Bytes,
        version: ProtocolVersion,
    ) {
        let _ = RelayToClientMsg::from_bytes(bytes, &KeyCache::test(), version); // only assert no panic
    }
}
