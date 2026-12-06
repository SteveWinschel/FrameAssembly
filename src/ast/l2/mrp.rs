//! Media Redundancy Protocol (MRP, IEC 62439-2) Layer 2 AST definitions.
//!
//! Defines [`MrpSpec`], the abstract syntax tree specification for IEC 62439-2 / PROFINET Media
//! Redundancy Protocol (`mrp`) ring control frames transmitted over Ethernet II (`EtherType =
//! 0x88E3`) to the IEC ring multicast destination `01:15:4E:00:00:01`. Each PDU encodes
//! `MRP_Version = 1` followed by a typed MRP TLV (`test` `0x02` default, `topologychange`
//! `0x03`, `linkdown` `0x04`, or `linkup` `0x05`), an `MRP_Common` TLV (`0x01`) carrying the
//! 16-bit `seqid` and Domain UUID, and the terminating `MRP_End` TLV (`0x00`).
//!
//! Canonical `.frasm` syntax:
//! `a -> b mrp [test|topologychange|linkdown|linkup] [prio <u16>] [sa <mac>] [portrole <u16>] [ringstate <u16>] [seqid <u16>]`

/// Media Redundancy Protocol (`mrp`, IEC 62439-2, EtherType `0x88E3`) frame specification.
///
/// Syntax mapping: `mrp [test|topologychange|linkdown|linkup] [prio <u16>] [sa <mac>] [portrole <u16>] [ringstate <u16>] [seqid <u16>]`
#[doc(alias = "mrp")]
#[doc(alias = "IEC 62439-2")]
#[doc(alias = "0x88E3")]
#[doc(alias = "test")]
#[doc(alias = "topologychange")]
#[doc(alias = "linkdown")]
#[doc(alias = "linkup")]
#[doc(alias = "prio")]
#[doc(alias = "sa")]
#[doc(alias = "portrole")]
#[doc(alias = "ringstate")]
#[doc(alias = "seqid")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MrpSpec<'a> {
    /// MRP frame TLV selector (`test`, `topologychange`, `linkdown`, or `linkup`; default `test`).
    pub msg_type: Option<&'a str>,
    /// 16-bit Media Redundancy Manager priority (`prio <u16>`, default `0x8000`).
    pub prio: Option<u16>,
    /// 48-bit Source Address MAC inside the MRP TLV (`sa <mac>`, defaults to sender MAC).
    pub sa: Option<[u8; 6]>,
    /// 16-bit ring port role code (`portrole <u16>`: `0` Primary, `1` Secondary; default `0`).
    pub port_role: Option<u16>,
    /// 16-bit MRP ring state code (`ringstate <u16>`: `0` Open, `1` Closed; default `1`).
    pub ring_state: Option<u16>,
    /// 16-bit `MRP_Common` sequence identifier (`seqid <u16>`, default `1`).
    pub seq_id: Option<u16>,
}
