//! Agent Extensibility Protocol (`agentx`, RFC 2741) Layer 7 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for RFC 2741 SNMP Agent Extensibility
//! (`agentx`) master/subagent packets carried over TCP port `705` (or UDP port `705` via
//! `transport udp`). Encodes the 20-byte AgentX header (`version = 1`, `NETWORK_BYTE_ORDER`
//! flags `0x10`, `sessionid`, `transid`, `pktid`, `payload_length`) and RFC 2741 bodies for
//! `open`, `close`, `register`, `notify`, `ping`, and `response` PDUs with AgentX `oid`
//! serialization.
//!
//! Canonical `.frasm` syntax:
//! `a -> b agentx [open | close | register | notify | ping | response] [sessionid <u32>] [transid <u32>] [pktid <u32>] [oid <oid>]`

/// RFC 2741 SNMP Agent Extensibility (`agentx`, TCP/UDP port `705`) specification.
///
/// Syntax mapping: `agentx [open | close | register | notify | ping | response] [sessionid <u32>] [transid <u32>] [pktid <u32>] [oid <oid>]`
#[doc(alias = "agentx")]
#[doc(alias = "AgentX")]
#[doc(alias = "RFC 2741")]
#[doc(alias = "RFC2741")]
#[doc(alias = "705")]
#[doc(alias = "open")]
#[doc(alias = "close")]
#[doc(alias = "register")]
#[doc(alias = "notify")]
#[doc(alias = "ping")]
#[doc(alias = "response")]
#[doc(alias = "sessionid")]
#[doc(alias = "transid")]
#[doc(alias = "pktid")]
#[doc(alias = "oid")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentxSpec<'a> {
    /// AgentX PDU type (`open`, `close`, `register`, `notify`, `ping`, `response`, default `open`).
    pub pdu_type: Option<&'a str>,
    /// 32-bit AgentX Session Identifier (`sessionid <u32>`, default `1`).
    pub session_id: Option<u32>,
    /// 32-bit AgentX Transaction Identifier (`transid <u32>`, default `1`).
    pub trans_id: Option<u32>,
    /// 32-bit AgentX Packet Identifier (`pktid <u32>`, default `1`).
    pub pkt_id: Option<u32>,
    /// Dotted AgentX Object Identifier (`oid <oid>`, default `"1.3.6.1.4.1"`).
    pub oid: Option<&'a str>,
}
