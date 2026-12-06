//! MACsec Key Agreement (MKA, IEEE 802.1X-2010 Section 11.11) Layer 2 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for IEEE 802.1X-2010 MACsec Key
//! Agreement (`mka`) frames transmitted over Ethernet II (`EtherType = 0x888E`, EAPOL Packet
//! Type `5` = EAPOL-MKA) addressed by default to the IEEE 802.1X PAE group multicast address
//! `01:80:C2:00:00:03`. Every MKPDU begins with the 4-byte EAPOL header followed by the Basic
//! Parameter Set carrying MKA Version `3`, Key Server Priority (`prio`), System Identifier and
//! Port (`SCI`), Actor Member Identifier (`mi`), Actor Message Number (`mn`), Algorithm Agility
//! `0x0080C201`, CAK Name (`ckn`), and an Integrity Check Value Indicator parameter set.
//!
//! Canonical `.frasm` syntax:
//! `a -> b mka [prio <u8>] [ckn "<hex>"] [mi "<hex>"] [mn <u32>]`

use alloc::vec::Vec;

/// IEEE 802.1X-2010 MACsec Key Agreement (`mka`, EtherType `0x888E`, EAPOL Type `5`) specification.
///
/// Syntax mapping: `mka [prio <u8>] [ckn "<hex>"] [mi "<hex>"] [mn <u32>]`
#[doc(alias = "mka")]
#[doc(alias = "EAPOL-MKA")]
#[doc(alias = "802.1X-2010")]
#[doc(alias = "0x888E")]
#[doc(alias = "prio")]
#[doc(alias = "ckn")]
#[doc(alias = "mi")]
#[doc(alias = "mn")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MkaSpec {
    /// 8-bit Key Server Priority (`prio <u8>`, default `16`).
    pub prio: Option<u8>,
    /// Connectivity Association Key Name bytes (`ckn "<hex>"`, 1..=32 octets, default `01020304`).
    pub ckn: Option<Vec<u8>>,
    /// 12-byte Actor Member Identifier (`mi "<hex>"`, zero-padded/truncated to 12 octets, default `aa` repeated).
    pub mi: Option<Vec<u8>>,
    /// 32-bit Actor Message Number (`mn <u32>`, default `1`).
    pub mn: Option<u32>,
}
