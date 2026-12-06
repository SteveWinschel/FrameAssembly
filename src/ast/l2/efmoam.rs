//! IEEE 802.3ah / Clause 57 Ethernet in the First Mile OAM (`efmoam`) Layer 2 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for IEEE 802.3 Clause 57 Slow Protocols
//! Ethernet OAM (`efmoam`, `EtherType = 0x8809`, `Subtype = 0x03`) frames addressed by default to
//! the Slow Protocols multicast MAC `01:80:C2:00:00:02`. Supports Information (`0x00`), Event
//! Notification (`0x01`), Variable Request (`0x02`), Variable Response (`0x03`), and Loopback
//! Control (`0x04`) OAMPDUs with explicit `flags` and Information TLV `revision` controls.
//!
//! Canonical `.frasm` syntax:
//! `a -> b efmoam [info | event | varreq | varresp | loopback] [flags <u16>] [revision <u16>]`

/// IEEE 802.3ah Slow Protocols Ethernet OAM (`efmoam`, EtherType `0x8809`, Subtype `0x03`) specification.
///
/// Syntax mapping: `efmoam [info | event | varreq | varresp | loopback] [flags <u16>] [revision <u16>]`
#[doc(alias = "efmoam")]
#[doc(alias = "802.3ah")]
#[doc(alias = "OAMPDU")]
#[doc(alias = "0x8809")]
#[doc(alias = "info")]
#[doc(alias = "event")]
#[doc(alias = "varreq")]
#[doc(alias = "varresp")]
#[doc(alias = "loopback")]
#[doc(alias = "flags")]
#[doc(alias = "revision")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EfmoamSpec<'a> {
    /// OAMPDU Code selector (`info`, `event`, `varreq`, `varresp`, or `loopback`, default `info`).
    pub code: Option<&'a str>,
    /// 16-bit Slow Protocols OAMPDU Flags field (`flags <u16>`, default `0x0050`).
    pub flags: Option<u16>,
    /// 16-bit OAM configuration Revision or sequence field (`revision <u16>`, default `1`).
    pub revision: Option<u16>,
}
