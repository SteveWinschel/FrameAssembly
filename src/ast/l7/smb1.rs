//! Server Message Block Version 1 / CIFS (`smb1`, MS-CIFS) Layer 7 AST definitions.
//!
//! Defines the Abstract Syntax Tree (AST) specification for legacy SMBv1 / CIFS (`smb1`) frames
//! carried over TCP port `445` (Direct Host) or TCP port `139` (NetBIOS Session Service).
//! Encapsulates each `\xFFSMB` 32-byte SMBv1 header (`negotiate`, `sessionsetup`, `treeconnect`,
//! `echo`, `trans2`, `response`, `ntstatus`, `tid`, `uid`, `mid`) and parameter/byte blocks
//! (including Negotiate `dialect` strings such as `"NT LM 0.12"`) inside a 4-byte NetBIOS
//! Session Message header.
//!
//! Canonical `.frasm` syntax:
//! `a -> b smb1 [negotiate | sessionsetup | treeconnect | echo | trans2] [response] [ntstatus <u32>] [tid <u16>] [uid <u16>] [mid <u16>] [dialect "<str>"]`

/// MS-CIFS Server Message Block Version 1 (`smb1`, TCP ports `445` and `139`) specification.
///
/// Syntax mapping: `smb1 [negotiate | sessionsetup | treeconnect | echo | trans2] [response] [ntstatus <u32>] [tid <u16>] [uid <u16>] [mid <u16>] [dialect "<str>"]`
#[doc(alias = "smb1")]
#[doc(alias = "CIFS")]
#[doc(alias = "MS-CIFS")]
#[doc(alias = "445")]
#[doc(alias = "139")]
#[doc(alias = "negotiate")]
#[doc(alias = "sessionsetup")]
#[doc(alias = "treeconnect")]
#[doc(alias = "echo")]
#[doc(alias = "trans2")]
#[doc(alias = "response")]
#[doc(alias = "ntstatus")]
#[doc(alias = "tid")]
#[doc(alias = "uid")]
#[doc(alias = "mid")]
#[doc(alias = "dialect")]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Smb1Spec<'a> {
    /// SMBv1 command selector (`negotiate`, `sessionsetup`, `treeconnect`, `echo`, `trans2`, default `negotiate`).
    pub cmd: Option<&'a str>,
    /// Sets the SMBv1 `SMB_FLAGS_REPLY` (`0x80`) response bit (`response`).
    pub is_response: bool,
    /// 32-bit NTSTATUS / SMB status code in little-endian wire order (`ntstatus <u32>`, default `0`).
    pub nt_status: Option<u32>,
    /// 16-bit Tree Identifier (`tid <u16>`, default `0`).
    pub tid: Option<u16>,
    /// 16-bit User Identifier (`uid <u16>`, default `0`).
    pub uid: Option<u16>,
    /// 16-bit Multiplex Identifier (`mid <u16>`, default `1`).
    pub mid: Option<u16>,
    /// Negotiate Dialect string (`dialect "<str>"`, default `"NT LM 0.12"`).
    pub dialect: Option<&'a str>,
}
