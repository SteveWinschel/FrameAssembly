//! RSYNC File Synchroniser Protocol (`rsync`) Abstract Syntax Tree definitions.
//!
//! Standard: rsync daemon protocol (IANA TCP 873). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// RSYNC File Synchroniser Protocol (`rsync`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RsyncSpec<'a> {
    /// rsync daemon line message kind (`kind`, range/enum: `greeting|authreq|ok|exit|error|module|motd`).
    pub kind: Option<&'a str>,
    /// Protocol major version number (`major`, range/enum: `20..=40`).
    pub major: Option<u32>,
    /// Protocol minor version number (`minor`, range/enum: `0..=9`).
    pub minor: Option<u32>,
    /// Requested module name or module list entry (`module`, range/enum: `0..128 ASCII chars`).
    pub module: Option<&'a str>,
    /// Message-of-the-day text line (`motd`, range/enum: `0..255 ASCII chars`).
    pub motd: Option<&'a str>,
    /// Base64 auth challenge nonce (`challenge`, range/enum: `0..64 ASCII chars`).
    pub challenge: Option<&'a str>,
    /// Supported digest list (e.g., sha512 sha256 md5 md4) (`digest`, range/enum: `0..64 ASCII chars`).
    pub digest: Option<&'a str>,
    /// Error text for @ERROR replies (`errtext`, range/enum: `0..255 ASCII chars`).
    pub errtext: Option<&'a str>,
    /// Client username for auth response (`user`, range/enum: `0..64 ASCII chars`).
    pub user: Option<&'a str>,
    /// Use CRLF line termination instead of LF (`crlf`, range/enum: `true|false`).
    pub crlf: Option<bool>,
}

impl<'a> RsyncSpec<'a> {
    /// Applies a single parsed `rsync` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("kind", FieldVal::Str(v)) => self.kind = Some(*v),
            ("major", FieldVal::U64(v)) => {
                self.major = Some(u32::try_from(*v).map_err(|_| "major out of range")?)
            }
            ("minor", FieldVal::U64(v)) => {
                self.minor = Some(u32::try_from(*v).map_err(|_| "minor out of range")?)
            }
            ("module", FieldVal::Str(v)) => self.module = Some(*v),
            ("motd", FieldVal::Str(v)) => self.motd = Some(*v),
            ("challenge", FieldVal::Str(v)) => self.challenge = Some(*v),
            ("digest", FieldVal::Str(v)) => self.digest = Some(*v),
            ("errtext", FieldVal::Str(v)) => self.errtext = Some(*v),
            ("user", FieldVal::Str(v)) => self.user = Some(*v),
            ("crlf", FieldVal::Bool(v)) => self.crlf = Some(*v),
            ("crlf", FieldVal::Flag) => self.crlf = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
