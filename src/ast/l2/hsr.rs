//! High-availability Seamless Redundancy (HSR, IEC 62439-3 Chapter 5) AST definitions.
//!
//! Defines [`HsrSpec`], the abstract syntax tree node representing IEC 62439-3 Clause 5
//! High-availability Seamless Redundancy (`hsr`) frames encapsulated directly over Ethernet II
//! using EtherType `0x892F`. Every HSR frame prepends a 6-byte HSR tag encoding the 4-bit
//! `Path` identifier (`pathid <0..=15>`, combining 3-bit `netid <0..=7>` and 1-bit `Lane`),
//! 12-bit `LSDUsize`, 16-bit `SeqNr` (`seqnum <u16>`), and encapsulated 16-bit `innerethertype`
//! (`0x88B5` local experimental default) before the inner Ethernet payload.
//!
//! Canonical `.frasm` syntax:
//! `a -> b hsr [pathid <0..=15>] [seqnum <u16>] [netid <0..=7>] [innerethertype <u16>]`

/// High-availability Seamless Redundancy (`hsr`, IEC 62439-3, EtherType `0x892F`) specification.
///
/// Syntax mapping: `hsr [pathid <0..=15>] [seqnum <u16>] [netid <0..=7>] [innerethertype <u16>]`
#[doc(alias = "hsr")]
#[doc(alias = "IEC 62439-3")]
#[doc(alias = "0x892F")]
#[doc(alias = "pathid")]
#[doc(alias = "seqnum")]
#[doc(alias = "netid")]
#[doc(alias = "innerethertype")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HsrSpec {
    /// 4-bit HSR Path identifier (`pathid <0..=15>`, combining 3-bit NetId and 1-bit LaneId; default `0`).
    pub path_id: Option<u8>,
    /// 16-bit HSR sequence number (`seqnum <u16>`, default `1`).
    pub seq_num: Option<u16>,
    /// 3-bit HSR Network ID (`netid <0..=7>`, sets upper 3 bits of the 4-bit Path field; default `0`).
    pub net_id: Option<u8>,
    /// 16-bit encapsulated inner EtherType inside the 6-byte HSR tag (`innerethertype <u16>`, default `0x88B5`).
    pub inner_ethertype: Option<u16>,
}
