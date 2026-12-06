//! FCoE Initialization Protocol (FIP, T11 FC-BB-5) Layer 2 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for FCoE Initialization Protocol (`fip`,
//! `EtherType = 0x8914`) control frames addressed by default to the FIP All-FCF/All-ENode
//! multicast address `01:10:18:01:00:01`. Supports VLAN Request (`vlanreq`), VLAN Notification
//! Reply (`vlanrep`), Discovery Solicitation (`sol`), Discovery Advertisement (`adv`), and Virtual
//! Link Instantiation `FLOGI` (`flogi`) messages with explicit `fcfmac` and `vlanid` descriptors.
//!
//! Canonical `.frasm` syntax:
//! `a -> b fip [vlanreq | vlanrep | sol | adv | flogi] [fcfmac <mac>] [vlanid <u16>]`

/// FCoE Initialization Protocol (`fip`, EtherType `0x8914`) specification.
///
/// Syntax mapping: `fip [vlanreq | vlanrep | sol | adv | flogi] [fcfmac <mac>] [vlanid <u16>]`
#[doc(alias = "fip")]
#[doc(alias = "FIP")]
#[doc(alias = "FC-BB-5")]
#[doc(alias = "0x8914")]
#[doc(alias = "vlanreq")]
#[doc(alias = "vlanrep")]
#[doc(alias = "sol")]
#[doc(alias = "adv")]
#[doc(alias = "flogi")]
#[doc(alias = "fcfmac")]
#[doc(alias = "vlanid")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FipSpec<'a> {
    /// FIP message opcode/subcode selector (`vlanreq`, `vlanrep`, `sol`, `adv`, or `flogi`, default `vlanreq`).
    pub msg_type: Option<&'a str>,
    /// 48-bit FCF or ENode MAC Address descriptor (`fcfmac <mac>`, default source MAC).
    pub fcf_mac: Option<[u8; 6]>,
    /// Optional 12-bit FCoE VLAN Identifier descriptor (`vlanid <u16>`, default `100` on `vlanrep`).
    pub vlan_id: Option<u16>,
}
