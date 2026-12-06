//! Internet Content Adaptation Protocol (`icap`, RFC 3507) Layer 7 AST definitions.
//!
//! This module defines [`IcapSpec`], the zero-copy abstract syntax tree (AST) representation for
//! synthesizing RFC 3507 Internet Content Adaptation Protocol requests and responses over TCP
//! port `1344`. Supported message modes cover `options`, `reqmod`, `respmod`, and `response`,
//! together with response `status` codes, target `uri` strings, ICAP endpoint `service` paths,
//! and response `istag` version tokens. Bare `icap` compiles with zero mandatory modifiers into
//! a valid `OPTIONS icap://<dst>/avscan ICAP/1.0` probe containing `Host` and `Encapsulated`
//! headers.
//!
//! Canonical `.frasm` syntax:
//! `a -> b icap [options|reqmod|respmod|response] [status <u16>] [uri <str>] [service <str>] [istag <str>]`

/// RFC 3507 Internet Content Adaptation Protocol (`icap`) specification.
///
/// Syntax mapping: `icap [options|reqmod|respmod|response] [status <u16>] [uri <str>] [service <str>] [istag <str>]`
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[doc(alias = "icap")]
#[doc(alias = "RFC 3507")]
#[doc(alias = "RFC3507")]
#[doc(alias = "1344")]
#[doc(alias = "options")]
#[doc(alias = "reqmod")]
#[doc(alias = "respmod")]
#[doc(alias = "response")]
#[doc(alias = "status")]
#[doc(alias = "uri")]
#[doc(alias = "service")]
#[doc(alias = "istag")]
pub struct IcapSpec<'a> {
    /// ICAP message type (`"options"`, `"reqmod"`, `"respmod"`, or `"response"`).
    pub msg_type: Option<&'a str>,
    /// Numeric ICAP response status code (default `200`).
    pub status: Option<u16>,
    /// Full or relative ICAP target URI (`uri <str>`).
    pub uri: Option<&'a str>,
    /// ICAP adaptation service path segment (`service <str>`, default `"avscan"`).
    pub service: Option<&'a str>,
    /// ICAP server `ISTag` token string (`istag <str>`, default `"FA-ICAP-001"`).
    pub istag: Option<&'a str>,
}
