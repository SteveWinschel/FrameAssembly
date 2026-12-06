//! Fibre Channel over Ethernet (FCoE, T11 FC-BB-5) Layer 2 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for T11 FC-BB-5 Fibre Channel over
//! Ethernet (`fcoe`, `EtherType = 0x8906`) encapsulation frames. Each FCoE packet consists of a
//! 14-byte FCoE encapsulation header (Version `0` plus Start-of-Frame `sof` byte, default `0x2E`
//! `SOFi3`), a 24-byte Fibre Channel frame header (`did`, `sid`, `oxid`, `TYPE = 0x01`), a
//! 4-byte-aligned FC payload, a little-endian IEEE 802.3 CRC-32 checksum over the FC frame, and
//! a 4-byte trailer (`eof` byte, default `0x42` `EOFt`, plus 3 reserved octets).
//!
//! Canonical `.frasm` syntax:
//! `a -> b fcoe [sof <u8>] [eof <u8>] [did <u32>] [sid <u32>] [oxid <u16>]`

/// Fibre Channel over Ethernet (`fcoe`, EtherType `0x8906`) specification.
///
/// Syntax mapping: `fcoe [sof <u8>] [eof <u8>] [did <u32>] [sid <u32>] [oxid <u16>]`
#[doc(alias = "fcoe")]
#[doc(alias = "FCoE")]
#[doc(alias = "FC-BB-5")]
#[doc(alias = "0x8906")]
#[doc(alias = "sof")]
#[doc(alias = "eof")]
#[doc(alias = "did")]
#[doc(alias = "sid")]
#[doc(alias = "oxid")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FcoeSpec {
    /// 8-bit FCoE Start-of-Frame delimiter (`sof <u8>`, default `0x2E` `SOFi3`).
    pub sof: Option<u8>,
    /// 8-bit FCoE End-of-Frame delimiter (`eof <u8>`, default `0x42` `EOFt`).
    pub eof: Option<u8>,
    /// 24-bit Fibre Channel Destination ID (`did <u32>`, default `0x010101`).
    pub d_id: Option<u32>,
    /// 24-bit Fibre Channel Source ID (`sid <u32>`, default `0x020202`).
    pub s_id: Option<u32>,
    /// 16-bit Originator Exchange ID (`oxid <u16>`, default `0x1234`).
    pub ox_id: Option<u16>,
}
