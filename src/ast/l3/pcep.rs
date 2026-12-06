//! Path Computation Element Communication Protocol (RFC 5440 / 8231 / 8664) AST definitions.
//!
//! This module defines [`PcepSpec`], the abstract syntax tree node for PCEP session and path
//! computation messages transmitted over TCP port `4189` (or SCTP via universal `transport sctp`).
//! Supported message types cover session establishment (`open`, `keepalive`, `close`), stateless
//! request/reply (`pcreq`, `pcrep`), and stateful PCE initiation, update, and reporting
//! (`pcinitiate`, `pcupd`, `pcrpt`), defaulting to `open` with Keepalive `30`s and DeadTimer `120`s.

/// Path Computation Element Communication Protocol (RFC 5440/8231/8664, TCP port `4189`) specification.
///
/// Syntax mapping: `pcep [open|keepalive|pcreq|pcrep|pcinitiate|pcupd|pcrpt|close] [sid <u8>] [keepalive <u8>] [deadtimer <u8>]`
#[doc(alias = "pcep")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PcepSpec<'a> {
    /// PCEP message type keyword (`open`, `keepalive`, `pcreq`, `pcrep`, `pcinitiate`, `pcupd`, `pcrpt`, or `close`; default `open`).
    pub msg_type: Option<&'a str>,
    /// 8-bit PCEP Session Identifier in the OPEN object (`sid <u8>`, default `0`).
    pub sid: Option<u8>,
    /// 8-bit Keepalive timer interval in seconds inside the OPEN object (`keepalive <u8>`, default `30`).
    pub keepalive: Option<u8>,
    /// 8-bit DeadTimer interval in seconds inside the OPEN object (`deadtimer <u8>`, default `120`).
    pub deadtimer: Option<u8>,
}
