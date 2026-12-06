//! NetBIOS Datagram Service (NBDGM, RFC 1001 / RFC 1002) Layer 7 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for RFC 1001 / RFC 1002 NetBIOS
//! Datagram Service (`nbdgm`) packets carried over UDP port `138`. Supports Direct Unique
//! (`0x10`), Direct Group (`0x11`), Broadcast (`0x12`), Datagram Error (`0x13`), and Datagram
//! Query Request (`0x14`) frames with Datagram ID (`dgmid`) and RFC 1001 34-byte First-Level
//! Encoded `srcname` and `dstname` endpoints.
//!
//! Canonical `.frasm` syntax:
//! `a -> b nbdgm [directunique | directgroup | broadcast | error | queryreq] [dgmid <u16>] [srcname "<str>"] [dstname "<str>"]`

/// RFC 1001 / RFC 1002 NetBIOS Datagram Service (`nbdgm`, UDP port `138`) specification.
///
/// Syntax mapping: `nbdgm [directunique | directgroup | broadcast | error | queryreq] [dgmid <u16>] [srcname "<str>"] [dstname "<str>"]`
#[doc(alias = "nbdgm")]
#[doc(alias = "NBDGM")]
#[doc(alias = "NBDS")]
#[doc(alias = "RFC 1001")]
#[doc(alias = "RFC 1002")]
#[doc(alias = "138")]
#[doc(alias = "directunique")]
#[doc(alias = "directgroup")]
#[doc(alias = "broadcast")]
#[doc(alias = "error")]
#[doc(alias = "queryreq")]
#[doc(alias = "dgmid")]
#[doc(alias = "srcname")]
#[doc(alias = "dstname")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NbdgmSpec<'a> {
    /// NBDGM message type (`directunique`, `directgroup`, `broadcast`, `error`, `queryreq`, default `directunique`).
    pub msg_type: Option<&'a str>,
    /// 16-bit NetBIOS Datagram Identifier (`dgmid <u16>`, default `1`).
    pub dgm_id: Option<u16>,
    /// Source NetBIOS name encoded via RFC 1001 First-Level Encoding (`srcname "<str>"`, default `"WORKSTATION"`).
    pub src_name: Option<&'a str>,
    /// Destination NetBIOS name encoded via RFC 1001 First-Level Encoding (`dstname "<str>"`, default `"SERVER"`).
    pub dst_name: Option<&'a str>,
}
