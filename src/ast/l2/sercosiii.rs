//! SERCOS III Industrial Real-Time Ethernet (IEC 61158-4-16) AST definitions.
//!
//! Defines [`SercosiiiSpec`], the abstract syntax tree specification for SERCOS III V1.1
//! (`sercosiii`) industrial real-time Ethernet frames carried over Ethernet II (`EtherType =
//! 0x88CD`) addressed by default to `01:80:C2:00:00:0E`. Every SERCOS III frame begins with a
//! 6-byte Master Synchronization Telegram (`MST`) header encoding the Telegram Type (`mst`
//! default `MDT0`, `mdt` `MDT1`, or `at` `AT0`), 4-bit Communication Phase (`phase <0..=4>`,
//! default `4` CP4), 3-bit cycle counter (`cyclecnt`), and 32-bit `MST CRC32`.
//!
//! Canonical `.frasm` syntax:
//! `a -> b sercosiii [mst|mdt|at] [phase <0..=4>] [cyclecnt <u16>]`

/// SERCOS III (`sercosiii`, IEC 61158-4-16, EtherType `0x88CD`) frame specification.
///
/// Syntax mapping: `sercosiii [mst|mdt|at] [phase <0..=4>] [cyclecnt <u16>]`
#[doc(alias = "sercosiii")]
#[doc(alias = "SERCOS")]
#[doc(alias = "siii")]
#[doc(alias = "0x88CD")]
#[doc(alias = "mst")]
#[doc(alias = "mdt")]
#[doc(alias = "at")]
#[doc(alias = "phase")]
#[doc(alias = "cyclecnt")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SercosiiiSpec<'a> {
    /// SERCOS III telegram selector (`mst`, `mdt`, or `at`; default `mst`).
    pub msg_type: Option<&'a str>,
    /// SERCOS III Communication Phase (`phase <0..=4>`: CP0..CP4; default `4`).
    pub phase: Option<u8>,
    /// SERCOS III cycle counter (`cyclecnt <u16>`, lower 3 bits encoded in the MST Phase Field; default `0`).
    pub cycle_cnt: Option<u16>,
}
