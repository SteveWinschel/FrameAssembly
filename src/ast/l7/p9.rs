//! Plan 9 File Protocol (9P2000 / 9P2000.L) Abstract Syntax Tree definitions.
//!
//! This module defines [`P9Spec`], the zero-copy AST representation of a little-endian 9P file
//! protocol message transported over TCP port `564`. Every 9P PDU opens with a 7-byte
//! little-endian header (`size[4]`, `type[1]`, `tag[2]`) covering protocol negotiation
//! (`Tversion`/`Rversion`), filesystem attach (`Tattach`/`Rattach`), path traversal
//! (`Twalk`/`Rwalk`), and 9P2000.L directory reads (`Treaddir`).

/// Plan 9 File Protocol (`9P2000` / `9P2000.L`) specification.
///
/// Syntax mapping: `p9 [tversion | rversion | tattach | rattach | twalk | rwalk | treaddir] [tag <u16>] [fid <u32>] [msize <u32>] [version <str>] [uname <str>]`
#[doc(alias = "p9")]
#[doc(alias = "9p")]
#[doc(alias = "9P2000")]
#[doc(alias = "9P2000.L")]
#[doc(alias = "564")]
#[doc(alias = "tversion")]
#[doc(alias = "rversion")]
#[doc(alias = "tattach")]
#[doc(alias = "rattach")]
#[doc(alias = "twalk")]
#[doc(alias = "rwalk")]
#[doc(alias = "treaddir")]
#[doc(alias = "tag")]
#[doc(alias = "fid")]
#[doc(alias = "msize")]
#[doc(alias = "version")]
#[doc(alias = "uname")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct P9Spec<'a> {
    /// Emit `Tversion` (`type = 100`, zero-arg default).
    pub is_tversion: bool,
    /// Emit `Rversion` (`type = 101`).
    pub is_rversion: bool,
    /// Emit `Tattach` (`type = 104`).
    pub is_tattach: bool,
    /// Emit `Rattach` (`type = 105`).
    pub is_rattach: bool,
    /// Emit `Twalk` (`type = 110`).
    pub is_twalk: bool,
    /// Emit `Rwalk` (`type = 111`).
    pub is_rwalk: bool,
    /// Emit 9P2000.L `Treaddir` (`type = 40`).
    pub is_treaddir: bool,
    /// Optional 16-bit request/reply `tag` (`0xFFFF` `NOTAG` default on `Tversion`/`Rversion`).
    pub tag: Option<u16>,
    /// Optional 32-bit file identifier `fid` (`attach`, `walk`, `readdir`).
    pub fid: Option<u32>,
    /// Optional maximum 9P message size `msize` in bytes (`8192` default).
    pub msize: Option<u32>,
    /// Optional 9P dialect version string (`"9P2000.L"` default).
    pub version: Option<&'a str>,
    /// Optional user identity name `uname` carried in `Tattach` (`"root"` default).
    pub uname: Option<&'a str>,
}
