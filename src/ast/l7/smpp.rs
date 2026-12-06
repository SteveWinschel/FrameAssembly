//! Short Message Peer-to-Peer (SMPP v3.4) Abstract Syntax Tree (AST) definitions.
//!
//! This module defines [`SmppSpec`], the zero-copy AST representation of an SMPP v3.4 PDU
//! transported over TCP port `2775`. Every SMPP frame opens with a 16-byte big-endian header
//! (`command_length`, `command_id`, `command_status`, `sequence_number`), where setting bit 31
//! (`0x8000_0000`) transforms a request command into its corresponding response PDU (`response`)
//! carrying status diagnostics, ESME credentials, addressing, and short message content.

/// Short Message Peer-to-Peer (SMPP v3.4) protocol specification.
///
/// Syntax mapping: `smpp [bindtransceiver | submitsm | deliversm | enquirelink | unbind] [response] [status <u32>] [seqnum <u32>] [systemid <str>] [srcaddr <str>] [dstaddr <str>] [message <str>]`
#[doc(alias = "smpp")]
#[doc(alias = "SMPP v3.4")]
#[doc(alias = "2775")]
#[doc(alias = "bindtransceiver")]
#[doc(alias = "submitsm")]
#[doc(alias = "deliversm")]
#[doc(alias = "enquirelink")]
#[doc(alias = "unbind")]
#[doc(alias = "response")]
#[doc(alias = "status")]
#[doc(alias = "seqnum")]
#[doc(alias = "systemid")]
#[doc(alias = "srcaddr")]
#[doc(alias = "dstaddr")]
#[doc(alias = "message")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SmppSpec<'a> {
    /// Emit `bind_transceiver` (`0x0000_0009`) or `bind_transceiver_resp` (`0x8000_0009`).
    pub is_bind_transceiver: bool,
    /// Emit `submit_sm` (`0x0000_0004`) or `submit_sm_resp` (`0x8000_0004`).
    pub is_submit_sm: bool,
    /// Emit `deliver_sm` (`0x0000_0005`) or `deliver_sm_resp` (`0x8000_0005`).
    pub is_deliver_sm: bool,
    /// Emit `enquire_link` (`0x0000_0015`) or `enquire_link_resp` (`0x8000_0015`).
    pub is_enquire_link: bool,
    /// Emit `unbind` (`0x0000_0006`) or `unbind_resp` (`0x8000_0006`).
    pub is_unbind: bool,
    /// Set response bit `0x8000_0000` on `command_id` to produce a `*_resp` PDU.
    pub is_response: bool,
    /// Optional 32-bit `command_status` error code (default `0`, `ESME_ROK`).
    pub status: Option<u32>,
    /// Optional 32-bit `sequence_number` correlating requests and responses (default `1`).
    pub seq_num: Option<u32>,
    /// Optional ESME/SMSC `system_id` COctet string for `bind_transceiver` (`systemid <str>`).
    pub system_id: Option<&'a str>,
    /// Optional originator `source_addr` COctet string for `submit_sm`/`deliver_sm` (`srcaddr <str>`).
    pub src_addr: Option<&'a str>,
    /// Optional recipient `destination_addr` COctet string for `submit_sm`/`deliver_sm` (`dstaddr <str>`).
    pub dst_addr: Option<&'a str>,
    /// Optional `short_message` payload text or `message_id` on responses (`message <str>`).
    pub message: Option<&'a str>,
}
