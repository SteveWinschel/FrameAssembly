//! Unitronics PCOM/TCP (`pcom`) Layer 7 AST definitions.
//!
//! This module defines [`PcomSpec`], the zero-copy abstract syntax tree (AST) representation for
//! synthesizing Unitronics Vision PLC PCOM ASCII and PCOM Binary frames encapsulated in the
//! 6-byte PCOM/TCP header over TCP port `20256`. Every field in [`PcomSpec`] is optional so bare
//! `pcom` emits a valid PCOM/TCP ASCII `ID` (`Send Identification`) query for unit `0`, while
//! `ascii`, `binary`, `transid`, `unitid`, and `command` customize every header and body field.
//!
//! Canonical `.frasm` syntax:
//! `a -> b pcom [ascii|binary] [transid <u16>] [unitid <u8>] [command <str>]`

/// Unitronics PCOM/TCP (`pcom`, TCP `20256`) industrial PLC protocol specification.
///
/// Syntax mapping: `pcom [ascii|binary] [transid <u16>] [unitid <u8>] [command <str>]`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[doc(alias = "pcom")]
#[doc(alias = "unitronics")]
#[doc(alias = "20256")]
#[doc(alias = "ascii")]
#[doc(alias = "binary")]
#[doc(alias = "transid")]
#[doc(alias = "unitid")]
#[doc(alias = "command")]
pub struct PcomSpec<'a> {
    /// PCOM framing mode (`"ascii"` mode `101` or `"binary"` mode `102`).
    pub mode: Option<&'a str>,
    /// 16-bit little-endian PCOM/TCP transaction identifier (`transid <u16>`, default `1`).
    pub trans_id: Option<u16>,
    /// 8-bit PLC unit / station address (`unitid <u8>`, default `0`).
    pub unit_id: Option<u8>,
    /// ASCII command string (default `"ID"`) or hex/ASCII Binary opcode byte (default `"4d"`).
    pub command: Option<&'a str>,
}
