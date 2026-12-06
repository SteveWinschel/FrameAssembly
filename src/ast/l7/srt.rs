//! Secure Reliable Transport (SRT) Abstract Syntax Tree definitions.
//!
//! This module defines [`SrtSpec`], the zero-copy AST representation of an SRT UDP streaming
//! control or media data packet targeting port `4200`. Zero-argument `srt` defaults to an HSv5
//! `HANDSHAKE` control packet (`0x8000`, magic `0x4A17`) so heuristic UDP dissectors attach cleanly,
//! alongside `DATA`, `ACK` (`0x8002`), `NAK` (`0x8003`), `KEEPALIVE` (`0x8001`), and `SHUTDOWN`
//! (`0x8005`) frames with optional `StreamID` extensions.

/// Secure Reliable Transport (SRT) protocol specification.
///
/// Syntax mapping: `srt [handshake | data | ack | nak | keepalive | shutdown] [sockid <u32>] [seqnum <u32>] [ts <u32>] [streamid <str>]`
#[doc(alias = "srt")]
#[doc(alias = "UDT")]
#[doc(alias = "HSv5")]
#[doc(alias = "4200")]
#[doc(alias = "handshake")]
#[doc(alias = "data")]
#[doc(alias = "ack")]
#[doc(alias = "nak")]
#[doc(alias = "keepalive")]
#[doc(alias = "shutdown")]
#[doc(alias = "sockid")]
#[doc(alias = "seqnum")]
#[doc(alias = "ts")]
#[doc(alias = "streamid")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SrtSpec<'a> {
    /// Emit HSv5 `HANDSHAKE` control packet (`0x8000`, zero-arg default).
    pub is_handshake: bool,
    /// Emit SRT `DATA` packet (`bit 31 = 0`).
    pub is_data: bool,
    /// Emit SRT `ACK` control packet (`0x8002`).
    pub is_ack: bool,
    /// Emit SRT `NAK` loss-report control packet (`0x8003`).
    pub is_nak: bool,
    /// Emit SRT `KEEPALIVE` control packet (`0x8001`).
    pub is_keepalive: bool,
    /// Emit SRT `SHUTDOWN` control packet (`0x8005`).
    pub is_shutdown: bool,
    /// Optional 32-bit Destination SRT Socket ID (`sockid <u32>`).
    pub sock_id: Option<u32>,
    /// Optional 31/32-bit sequence number (`seqnum <u32>`).
    pub seq_num: Option<u32>,
    /// Optional 32-bit microsecond SRT timestamp (`ts <u32>`, default `1000`).
    pub ts: Option<u32>,
    /// Optional HSv5 StreamID extension string (`streamid <str>`).
    pub stream_id: Option<&'a str>,
}
