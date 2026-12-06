//! Generalized Precision Time Protocol (gPTP, IEEE 802.1AS) Layer 2 AST definitions.
//!
//! Defines [`GptpSpec`], the abstract syntax tree node representing IEEE 802.1AS Generalized
//! Precision Time Protocol (`gptp`) Layer 2 timing frames transported directly over Ethernet II
//! (`EtherType = 0x88F7`) to the link-local PTP peer-delay multicast address `01:80:C2:00:00:0E`.
//! Unlike UDP-encapsulated IEEE 1588v2 `ptp`, every gPTP header sets `majorSdoId = 0x1` in the
//! upper nibble of byte `0` and supports `sync`, `followup` (with IEEE 802.1AS Follow_Up TLV),
//! `pdelayreq`, `pdelayresp`, and `announce`.
//!
//! Canonical `.frasm` syntax:
//! `a -> b gptp [sync|followup|pdelayreq|pdelayresp|announce] [domain <u8>] [seqid <u16>] [clockid <u64>]`

/// Generalized Precision Time Protocol (`gptp`, IEEE 802.1AS, EtherType `0x88F7`) specification.
///
/// Syntax mapping: `gptp [sync|followup|pdelayreq|pdelayresp|announce] [domain <u8>] [seqid <u16>] [clockid <u64>]`
#[doc(alias = "gptp")]
#[doc(alias = "802.1AS")]
#[doc(alias = "0x88F7")]
#[doc(alias = "sync")]
#[doc(alias = "followup")]
#[doc(alias = "pdelayreq")]
#[doc(alias = "pdelayresp")]
#[doc(alias = "announce")]
#[doc(alias = "domain")]
#[doc(alias = "seqid")]
#[doc(alias = "clockid")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GptpSpec<'a> {
    /// IEEE 802.1AS gPTP message type (`sync`, `followup`, `pdelayreq`, `pdelayresp`, or `announce`; default `sync`).
    pub msg_type: Option<&'a str>,
    /// 8-bit gPTP `domainNumber` (`domain <u8>`, default `0`).
    pub domain: Option<u8>,
    /// 16-bit gPTP `sequenceId` (`seqid <u16>`, default `1`).
    pub seq_id: Option<u16>,
    /// 64-bit IEEE EUI-64 `ClockIdentity` (`clockid <u64>`, default `0x0000_00FF_FE00_0001`).
    pub clock_id: Option<u64>,
}
