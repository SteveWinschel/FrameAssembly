//! IEEE 802.1CB FRER Redundancy Tag (R-TAG) Layer 2 AST definitions.
//!
//! Defines [`RtagSpec`], the abstract syntax tree specification for IEEE 802.1CB Frame
//! Replication and Elimination for Reliability (FRER) Redundancy Tag (`rtag`) frames carried
//! directly over Ethernet II using EtherType `0xF1C1`. The 6-byte R-TAG header encodes a 16-bit
//! reserved field (`0x0000`), a 16-bit FRER Sequence Number (`seqnum <u16>`), and a 16-bit
//! encapsulated `innerethertype` (`0x88B5` local experimental default) ahead of the payload.
//!
//! Canonical `.frasm` syntax:
//! `a -> b rtag [seqnum <u16>] [innerethertype <u16>]`

/// IEEE 802.1CB FRER Redundancy Tag (`rtag`, EtherType `0xF1C1`) specification.
///
/// Syntax mapping: `rtag [seqnum <u16>] [innerethertype <u16>]`
#[doc(alias = "rtag")]
#[doc(alias = "802.1CB")]
#[doc(alias = "FRER")]
#[doc(alias = "0xF1C1")]
#[doc(alias = "seqnum")]
#[doc(alias = "innerethertype")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RtagSpec {
    /// 16-bit IEEE 802.1CB FRER sequence number (`seqnum <u16>`, default `1`).
    pub seq_num: Option<u16>,
    /// 16-bit inner EtherType following the 6-byte R-TAG (`innerethertype <u16>`, default `0x88B5`).
    pub inner_ethertype: Option<u16>,
}
