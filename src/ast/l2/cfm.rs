//! IEEE 802.1ag Connectivity Fault Management and ITU-T Y.1731 / G.8032 Ethernet OAM AST definitions.
//!
//! This module defines [`CfmSpec`], the abstract syntax tree node representing Layer 2
//! Ethernet Operations, Administration, and Maintenance (OAM) frames carried directly over
//! EtherType `0x8902`. Supported opcodes include Continuity Check Messages (`ccm`), Loopback
//! (`lbm`, `lbr`), Linktrace (`ltm`, `ltr`), Delay Measurement (`dmm`, `dmr`), and G.8032 Ring
//! Automatic Protection Switching (`raps`), defaulting to a 75-byte CCM PDU targeting multicast
//! destination `01:80:c2:00:00:30` at Maintenance Domain Level `0`.

/// IEEE 802.1ag Connectivity Fault Management (CFM / Y.1731 / G.8032) Layer 2 frame specification.
///
/// Syntax mapping: `cfm [ccm|lbm|lbr|ltm|ltr|dmm|dmr|raps] [mdlevel <0..=7>] [mepid <u16>] [maid <str>] [seqnum <u32>]`
#[doc(alias = "cfm")]
#[doc(alias = "802.1ag")]
#[doc(alias = "y.1731")]
#[doc(alias = "g.8032")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CfmSpec<'a> {
    /// CFM OAM PDU opcode keyword (`ccm`, `lbm`, `lbr`, `ltm`, `ltr`, `dmm`, `dmr`, or `raps`; default `ccm`).
    pub msg_type: Option<&'a str>,
    /// 3-bit Maintenance Domain Level (`mdlevel <0..=7>`, default `0`).
    pub md_level: Option<u8>,
    /// 16-bit Maintenance Association End Point identifier (`mepid <u16>`, default `1` in CCM).
    pub mep_id: Option<u16>,
    /// Maintenance Association Identifier string encoded into the 48-byte CCM MAID field (`maid <str>`, default `"MAID1"`).
    pub maid: Option<&'a str>,
    /// 32-bit sequence number or transaction identifier (`seqnum <u32>`, default `1`).
    pub seq_num: Option<u32>,
}
