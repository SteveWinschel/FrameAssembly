//! Control And Provisioning of Wireless Access Points (CAPWAP, RFC 5415) AST definitions.
//!
//! This module defines [`CapwapSpec`], representing RFC 5415 CAPWAP packets transmitted over UDP
//! control port `5246` by default or UDP data port `5247` when the `data` modifier is selected.
//! Control packets carry an 8-byte CAPWAP preamble/transport header, an 8-byte control header
//! encoding message type and sequence number, and a WTP Name message element (`wtpname`).

/// Control And Provisioning of Wireless Access Points (RFC 5415, UDP `5246`/`5247`) specification.
///
/// Syntax mapping: `capwap [discoveryreq|discoveryresp|joinreq|joinresp|echoreq|echoresp|data] [msgtype <u32>] [seqnum <u8>] [wtpname <str>]`
#[doc(alias = "capwap")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapwapSpec<'a> {
    /// CAPWAP control message keyword (`discoveryreq`, `discoveryresp`, `joinreq`, `joinresp`, `echoreq`, `echoresp`, or `data`; default `discoveryreq`).
    pub msg_type: Option<&'a str>,
    /// Send CAPWAP data-tunnel frame on UDP port `5247` rather than control channel on port `5246` (`data`).
    pub is_data: bool,
    /// Explicit 32-bit CAPWAP control message type overriding `msg_type` (`msgtype <u32>`).
    pub msg_type_num: Option<u32>,
    /// 8-bit CAPWAP control sequence number (`seqnum <u8>`, default `1`).
    pub seq_num: Option<u8>,
    /// WTP Name message element string (TLV type `45`, `wtpname <str>`, default `"wtp1"`).
    pub wtp_name: Option<&'a str>,
}
