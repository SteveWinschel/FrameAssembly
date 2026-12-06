//! Service Location Protocol v2 (SLP, RFC 2608) Abstract Syntax Tree definitions.
//!
//! This module defines [`SlpSpec`], the zero-copy AST representation of an RFC 2608 Service
//! Location Protocol v2 frame transported over UDP or TCP port `427`. Every SLPv2 message starts
//! with `version = 2`, 8-bit `function_id`, 24-bit big-endian total packet `length`, flags, 24-bit
//! next-extension offset, 16-bit `xid`, and `"en"` language tag, followed by `SrvRqst`,
//! `SrvRply`, `SrvReg`, `AttrRqst`, or `SrvTypeRqst` fields.

/// Service Location Protocol v2 (SLP, RFC 2608) specification.
///
/// Syntax mapping: `slp [srvrqst | srvrply | srvreg | attrrqst | srvtyperqst] [xid <u16>] [srvtype <str>] [url <str>] [scopelist <str>]`
#[doc(alias = "slp")]
#[doc(alias = "SRVLOC")]
#[doc(alias = "RFC 2608")]
#[doc(alias = "427")]
#[doc(alias = "srvrqst")]
#[doc(alias = "srvrply")]
#[doc(alias = "srvreg")]
#[doc(alias = "attrrqst")]
#[doc(alias = "srvtyperqst")]
#[doc(alias = "xid")]
#[doc(alias = "srvtype")]
#[doc(alias = "url")]
#[doc(alias = "scopelist")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SlpSpec<'a> {
    /// Emit `SrvRqst` Service Request (`function_id = 1`, zero-arg default).
    pub is_srv_rqst: bool,
    /// Emit `SrvRply` Service Reply (`function_id = 2`).
    pub is_srv_rply: bool,
    /// Emit `SrvReg` Service Registration (`function_id = 3`).
    pub is_srv_reg: bool,
    /// Emit `AttrRqst` Attribute Request (`function_id = 6`).
    pub is_attr_rqst: bool,
    /// Emit `SrvTypeRqst` Service Type Request (`function_id = 9`).
    pub is_srv_type_rqst: bool,
    /// Optional 16-bit SLP transaction identifier (`xid <u16>`, default `1`).
    pub xid: Option<u16>,
    /// Optional SLP service type string (e.g., `"service:test"`, `srvtype <str>`).
    pub srv_type: Option<&'a str>,
    /// Optional SLP service URL string (`url <str>`).
    pub url: Option<&'a str>,
    /// Optional comma-separated SLP scope list (`"DEFAULT"`, `scopelist <str>`).
    pub scope_list: Option<&'a str>,
}
