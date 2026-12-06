//! Beckhoff TwinCAT Automation Device Specification / Automation Message Specification (`ams`) Layer 7 AST definitions.
//!
//! This module defines [`AmsSpec`], the zero-copy abstract syntax tree (AST) representation for
//! synthesizing Beckhoff TwinCAT ADS/AMS industrial PLC request and response frames over TCP port
//! `48898`. Every field in [`AmsSpec`] is optional so bare `ams` emits a valid 50-byte
//! AMS/TCP `ADS Read Request` targeting AMS port `851` (TwinCAT 3 PLC Runtime 1), while explicit
//! command selectors (`readdeviceinfo`, `read`, `write`, `readstate`, `writectrl`, `readwrite`),
//! `response` flags, `targetnetid`/`srcnetid`, `dstamsport`/`srcamsport`, `indexgroup`,
//! `indexoffset`, and `invokeid` customize every ADS/AMS header and body field deterministically.
//!
//! Canonical `.frasm` syntax:
//! `a -> b ams [readdeviceinfo|read|write|readstate|writectrl|readwrite] [response] [targetnetid <str>] [srcnetid <str>] [dstamsport <u16>] [srcamsport <u16>] [indexgroup <u32>] [indexoffset <u32>] [invokeid <u32>]`

/// Beckhoff TwinCAT ADS/AMS (`ams`, TCP `48898`) industrial PLC specification.
///
/// Syntax mapping: `ams [readdeviceinfo|read|write|readstate|writectrl|readwrite] [response] [targetnetid <str>] [srcnetid <str>] [dstamsport <u16>] [srcamsport <u16>] [indexgroup <u32>] [indexoffset <u32>] [invokeid <u32>]`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[doc(alias = "ams")]
#[doc(alias = "ads")]
#[doc(alias = "TwinCAT")]
#[doc(alias = "48898")]
#[doc(alias = "readdeviceinfo")]
#[doc(alias = "read")]
#[doc(alias = "write")]
#[doc(alias = "readstate")]
#[doc(alias = "writectrl")]
#[doc(alias = "readwrite")]
#[doc(alias = "response")]
#[doc(alias = "targetnetid")]
#[doc(alias = "srcnetid")]
#[doc(alias = "dstamsport")]
#[doc(alias = "srcamsport")]
#[doc(alias = "indexgroup")]
#[doc(alias = "indexoffset")]
#[doc(alias = "invokeid")]
pub struct AmsSpec<'a> {
    /// ADS command identifier (`"readdeviceinfo"`, `"read"`, `"write"`, `"readstate"`, `"writectrl"`, or `"readwrite"`).
    pub cmd: Option<&'a str>,
    /// Marks the frame as an ADS response (`StateFlags` bit `0`, `0x0005` vs `0x0004`).
    pub is_response: bool,
    /// Target 6-octet AmsNetId dotted string (`targetnetid <str>`, default `"10.0.0.2.1.1"`).
    pub target_net_id: Option<&'a str>,
    /// Sender 6-octet AmsNetId dotted string (`srcnetid <str>`, default `"10.0.0.1.1.1"`).
    pub src_net_id: Option<&'a str>,
    /// 16-bit target AMS port (`dstamsport <u16>`, default `851`).
    pub dst_ams_port: Option<u16>,
    /// 16-bit sender AMS port (`srcamsport <u16>`, default `32905`).
    pub src_ams_port: Option<u16>,
    /// 32-bit ADS Index Group (`indexgroup <u32>`, default `0x4020`).
    pub index_group: Option<u32>,
    /// 32-bit ADS Index Offset (`indexoffset <u32>`, default `0`).
    pub index_offset: Option<u32>,
    /// 32-bit ADS Invoke ID (`invokeid <u32>`, default `1`).
    pub invoke_id: Option<u32>,
}
