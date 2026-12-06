//! Cisco Dynamic Trunking Protocol (`dtp`, LLC/SNAP PID `0x2004`) Layer 2 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for Cisco Dynamic Trunking Protocol
//! (`dtp`) frames transmitted over IEEE 802.3 LLC/SNAP (`OUI = 00:00:0C`, `PID = 0x2004`)
//! addressed by default to the Cisco multicast destination `01:00:0C:CC:CC:CC`. Encodes DTP
//! Version `1` followed by Domain (`0x0001`), Trunk Status (`0x0002`), Trunk Type (`0x0003`),
//! and Sender ID Neighbor MAC (`0x0004`) TLVs.
//!
//! Canonical `.frasm` syntax:
//! `a -> b dtp [domain "<str>"] [trunkstatus <u8>] [trunktype <u8>] [neighbor <mac>]`

/// Cisco Dynamic Trunking Protocol (`dtp`, SNAP PID `0x2004`) specification.
///
/// Syntax mapping: `dtp [domain "<str>"] [trunkstatus <u8>] [trunktype <u8>] [neighbor <mac>]`
#[doc(alias = "dtp")]
#[doc(alias = "DTP")]
#[doc(alias = "0x2004")]
#[doc(alias = "domain")]
#[doc(alias = "trunkstatus")]
#[doc(alias = "trunktype")]
#[doc(alias = "neighbor")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DtpSpec<'a> {
    /// DTP Domain TLV string (`domain "<str>"`, default `"CORP"`).
    pub domain: Option<&'a str>,
    /// 8-bit Trunk Status Operating/Administrative TLV byte (`trunkstatus <u8>`, default `0x81`).
    pub trunk_status: Option<u8>,
    /// 8-bit Trunk Type Operating/Administrative TLV byte (`trunktype <u8>`, default `0xA5`).
    pub trunk_type: Option<u8>,
    /// 48-bit Neighbor / Sender ID MAC Address TLV (`neighbor <mac>`, default source MAC).
    pub neighbor: Option<[u8; 6]>,
}
