//! Cisco VLAN Trunking Protocol (`vtp`, LLC/SNAP PID `0x2003`) Layer 2 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for Cisco VLAN Trunking Protocol (`vtp`)
//! frames carried over IEEE 802.3 LLC/SNAP (`OUI = 00:00:0C`, `PID = 0x2003`) addressed by
//! default to the Cisco multicast destination `01:00:0C:CC:CC:CC`. Supports Summary Advertisement
//! (`summaryadv`), Subset Advertisement (`subsetadv`), Advertisement Request (`advreq`), and Join
//! (`join`) messages with 32-byte padded Management Domain (`domain`) and `revision` number.
//!
//! Canonical `.frasm` syntax:
//! `a -> b vtp [summaryadv | subsetadv | advreq | join] [domain "<str>"] [revision <u32>]`

/// Cisco VLAN Trunking Protocol (`vtp`, SNAP PID `0x2003`) specification.
///
/// Syntax mapping: `vtp [summaryadv | subsetadv | advreq | join] [domain "<str>"] [revision <u32>]`
#[doc(alias = "vtp")]
#[doc(alias = "VTP")]
#[doc(alias = "0x2003")]
#[doc(alias = "summaryadv")]
#[doc(alias = "subsetadv")]
#[doc(alias = "advreq")]
#[doc(alias = "join")]
#[doc(alias = "domain")]
#[doc(alias = "revision")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VtpSpec<'a> {
    /// VTP message code selector (`summaryadv`, `subsetadv`, `advreq`, or `join`, default `summaryadv`).
    pub code: Option<&'a str>,
    /// VTP Management Domain string up to 32 bytes (`domain "<str>"`, default `"CORP"`).
    pub domain: Option<&'a str>,
    /// 32-bit VTP Configuration Revision Number (`revision <u32>`, default `1`).
    pub revision: Option<u32>,
}
