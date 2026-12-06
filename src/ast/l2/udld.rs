//! Cisco UniDirectional Link Detection (UDLD, RFC 5171) Layer 2 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for Cisco UniDirectional Link Detection
//! (`udld`) packets encapsulated inside IEEE 802.3 LLC/SNAP (`OUI = 00:00:0C`, `PID = 0x0111`)
//! frames addressed by default to the Cisco multicast destination `01:00:0C:CC:CC:CC`. Encodes the
//! 4-byte UDLD header (Version `1`, opcode `probe`, `echo`, or `flush`, flags, IP checksum) and
//! Device ID, Port ID, Echo, Message Interval, and Timeout Interval TLVs.
//!
//! Canonical `.frasm` syntax:
//! `a -> b udld [probe | echo | flush] [deviceid "<str>"] [portid "<str>"]`

/// Cisco UniDirectional Link Detection (`udld`, RFC 5171, SNAP PID `0x0111`) specification.
///
/// Syntax mapping: `udld [probe | echo | flush] [deviceid "<str>"] [portid "<str>"]`
#[doc(alias = "udld")]
#[doc(alias = "UDLD")]
#[doc(alias = "RFC 5171")]
#[doc(alias = "RFC5171")]
#[doc(alias = "0x0111")]
#[doc(alias = "probe")]
#[doc(alias = "echo")]
#[doc(alias = "flush")]
#[doc(alias = "deviceid")]
#[doc(alias = "portid")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UdldSpec<'a> {
    /// UDLD opcode (`probe`, `echo`, or `flush`, default `probe`).
    pub opcode: Option<&'a str>,
    /// Sender Device ID TLV string (`deviceid "<str>"`, default `"switch1"`).
    pub device_id: Option<&'a str>,
    /// Sender Port ID TLV string (`portid "<str>"`, default `"GigabitEthernet0/1"`).
    pub port_id: Option<&'a str>,
}
