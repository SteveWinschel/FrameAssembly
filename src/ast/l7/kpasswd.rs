//! Kerberos Set/Change Password Protocol (`kpasswd`, RFC 3244) Layer 7 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for RFC 3244 Kerberos Change/Set
//! Password (`kpasswd`) packets carried over UDP port `464` (or TCP port `464` with `transport tcp`).
//! Encodes the RFC 3244 message header (`message length`, `protocol version` `0x0001` or `0xFF80`,
//! `AP-REQ`/`AP-REP` length), minimal DER-encoded Kerberos `AP-REQ` (`0x6E`) or `AP-REP` (`0x6F`),
//! and `KRB-PRIV` (`0x75`) carrying an `EncKrbPrivPart` (`eTYPE-NULL`) encoding the 16-bit
//! `resultcode`.
//!
//! Canonical `.frasm` syntax:
//! `a -> b kpasswd [request | reply] [version <u16>] [resultcode <u16>]`

/// RFC 3244 Kerberos Set/Change Password (`kpasswd`, UDP/TCP port `464`) specification.
///
/// Syntax mapping: `kpasswd [request | reply] [version <u16>] [resultcode <u16>]`
#[doc(alias = "kpasswd")]
#[doc(alias = "KPASSWD")]
#[doc(alias = "RFC 3244")]
#[doc(alias = "RFC3244")]
#[doc(alias = "464")]
#[doc(alias = "request")]
#[doc(alias = "reply")]
#[doc(alias = "version")]
#[doc(alias = "resultcode")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KpasswdSpec<'a> {
    /// Kpasswd message direction (`request` or `reply`, default `request`).
    pub msg_type: Option<&'a str>,
    /// 16-bit protocol version (`version <u16>`, default `0x0001`, or `0xFF80` for Set Password).
    pub version: Option<u16>,
    /// 16-bit RFC 3244 status result code (`resultcode <u16>`, default `0`).
    pub result_code: Option<u16>,
}
