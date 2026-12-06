//! IEC 61850-90-5 Routable GOOSE / Sampled Values (`rgoose`) Layer 7 AST definitions.
//!
//! This module defines [`RgooseSpec`], the zero-copy abstract syntax tree (AST) representation for
//! synthesizing IEC 61850-90-5 Routable GOOSE (`rgoose`) and Routable Sampled Values (`rgoose sv`)
//! frames carried over RFC 1240 CLTP on UDP port `102`. Every field in [`RgooseSpec`] is optional
//! so bare `rgoose` emits a valid R-GOOSE packet carrying `IED1/LLN0$GO$gcb01`, while `sv`,
//! `spduid`, `gocbref`, `datset`, `goid`, `stnum`, and `sqnum` customize every header and PDU field.
//!
//! Canonical `.frasm` syntax:
//! `a -> b rgoose [sv] [spduid <u32>] [gocbref <str>] [datset <str>] [goid <str>] [stnum <u32>] [sqnum <u32>]`

/// IEC 61850-90-5 Routable GOOSE / R-SV (`rgoose`, UDP `102`) substation protocol specification.
///
/// Syntax mapping: `rgoose [sv] [spduid <u32>] [gocbref <str>] [datset <str>] [goid <str>] [stnum <u32>] [sqnum <u32>]`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[doc(alias = "rgoose")]
#[doc(alias = "r-goose")]
#[doc(alias = "r-sv")]
#[doc(alias = "iec61850-90-5")]
#[doc(alias = "102")]
#[doc(alias = "sv")]
#[doc(alias = "spduid")]
#[doc(alias = "gocbref")]
#[doc(alias = "datset")]
#[doc(alias = "goid")]
#[doc(alias = "stnum")]
#[doc(alias = "sqnum")]
pub struct RgooseSpec<'a> {
    /// Emits IEC 61850-90-5 Routable Sampled Values (`0xA2` / `savPdu`) instead of R-GOOSE (`0xA1`).
    pub sv: bool,
    /// Session Protocol Data Unit sequence number (`spduid <u32>`, default `1`).
    pub spdu_id: Option<u32>,
    /// GOOSE Control Block reference string (`gocbref <str>`, default `"IED1/LLN0$GO$gcb01"`).
    pub gocb_ref: Option<&'a str>,
    /// Data set reference string (`datset <str>`, default `"IED1/LLN0$ds01"` for R-GOOSE).
    pub dat_set: Option<&'a str>,
    /// GOOSE identifier (`goid <str>`, default `"gcb01"`) or R-SV `svID` (default `"IED1MU01"`).
    pub go_id: Option<&'a str>,
    /// State change counter (`stnum <u32>`, default `1`; maps to `confRev` in `sv` mode).
    pub st_num: Option<u32>,
    /// Sequence counter (`sqnum <u32>`, default `0`; maps to `smpCnt` in `sv` mode).
    pub sq_num: Option<u32>,
}
