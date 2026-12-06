//! Parallel Redundancy Protocol (PRP, IEC 62439-3 Chapter 4) Supervision AST definitions.
//!
//! Defines [`PrpSpec`], the abstract syntax tree specification for IEC 62439-3 Clause 4 Parallel
//! Redundancy Protocol (`prp`) Supervision frames transmitted over Ethernet II (`EtherType =
//! 0x88FB`) to the IEC PRP Supervision multicast destination `01:15:4E:00:01:00`. Each
//! Supervision frame encodes the 4-bit `Path`, 12-bit `Version` (`1`), 16-bit Supervision
//! sequence number (`seqnum`), TLV 1 specifying Duplicate Discard (`20`, default) or Duplicate
//! Accept (`21`) alongside the 6-byte source `macaddress`, and the End-of-TLVs marker (`0, 0`).
//!
//! Canonical `.frasm` syntax:
//! `a -> b prp [duplicateaccept|duplicatediscard] [seqnum <u16>] [macaddress <mac>]`

/// Parallel Redundancy Protocol (`prp`, IEC 62439-3, EtherType `0x88FB`) Supervision specification.
///
/// Syntax mapping: `prp [duplicateaccept|duplicatediscard] [seqnum <u16>] [macaddress <mac>]`
#[doc(alias = "prp")]
#[doc(alias = "IEC 62439-3")]
#[doc(alias = "0x88FB")]
#[doc(alias = "duplicateaccept")]
#[doc(alias = "duplicatediscard")]
#[doc(alias = "seqnum")]
#[doc(alias = "macaddress")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrpSpec {
    /// Selects Duplicate Accept (`duplicateaccept`, TLV type `21`) rather than Duplicate Discard (`duplicatediscard`, TLV type `20`, default `false`).
    pub duplicate_accept: bool,
    /// 16-bit PRP Supervision sequence number (`seqnum <u16>`, default `1`).
    pub seq_num: Option<u16>,
    /// 48-bit source MAC address encoded in Supervision TLV 1 (`macaddress <mac>`, defaults to sender MAC).
    pub mac_address: Option<[u8; 6]>,
}
