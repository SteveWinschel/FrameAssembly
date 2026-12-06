//! IEEE 1722 Audio Video Transport Protocol (AVTP) Layer 2 AST definitions.
//!
//! Defines [`AvtpSpec`], the abstract syntax tree node representing IEEE 1722 Audio Video
//! Transport Protocol (`avtp`) frames encapsulated directly over Ethernet II (`EtherType =
//! 0x22F0`) addressed by default to the IEEE 1722 multicast MAC `91:E0:F0:01:00:00`. Supports
//! AVTP Audio Format (`aaf`, subtype `0x02` default), IEC 61883/IIDC (`iec61883`, `0x00`),
//! Compressed Video Format (`cvf`, `0x03`), Non-Time-Synchronous Control (`ntcf`, `0x82`),
//! Time-Synchronous Control (`tscfa`, `0x05`), and MAAP (`maap`, `0xFE`) with `streamid`,
//! `seqnum`, and `avtptime`.
//!
//! Canonical `.frasm` syntax:
//! `a -> b avtp [aaf|iec61883|cvf|ntcf|tscfa|maap] [streamid <u64>] [seqnum <u8>] [avtptime <u32>]`

/// IEEE 1722 Audio Video Transport Protocol (`avtp`, EtherType `0x22F0`) specification.
///
/// Syntax mapping: `avtp [aaf|iec61883|cvf|ntcf|tscfa|maap] [streamid <u64>] [seqnum <u8>] [avtptime <u32>]`
#[doc(alias = "avtp")]
#[doc(alias = "IEEE 1722")]
#[doc(alias = "0x22F0")]
#[doc(alias = "aaf")]
#[doc(alias = "iec61883")]
#[doc(alias = "cvf")]
#[doc(alias = "ntcf")]
#[doc(alias = "tscfa")]
#[doc(alias = "maap")]
#[doc(alias = "streamid")]
#[doc(alias = "seqnum")]
#[doc(alias = "avtptime")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AvtpSpec<'a> {
    /// IEEE 1722 AVTP subtype keyword (`aaf`, `iec61883`, `cvf`, `ntcf`, `tscfa`, or `maap`; default `aaf`).
    pub msg_type: Option<&'a str>,
    /// 64-bit AVTP Stream ID (`streamid <u64>`, default `1`).
    pub stream_id: Option<u64>,
    /// 8-bit AVTP sequence number (`seqnum <u8>`, default `1`).
    pub seq_num: Option<u8>,
    /// 32-bit AVTP presentation timestamp in nanoseconds (`avtptime <u32>`, default `0`).
    pub avtp_time: Option<u32>,
}
