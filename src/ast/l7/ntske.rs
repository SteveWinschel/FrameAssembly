//! RFC 8915 Network Time Security Key Establishment (NTS-KE, TCP 4460) (`ntske`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;

/// RFC 8915 Network Time Security Key Establishment (NTS-KE, TCP 4460) (`ntske`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NtskeSpec<'a> {
    /// TLS ALPN protocol name (default `"ntske/1"`).
    pub alpn: Option<&'a str>,
    /// Optional TLS Server Name Indication hostname.
    pub sni: Option<&'a str>,
    /// Cleartext NTS-KE record type (default `1`).
    pub rectype: Option<u16>,
    /// Critical MSB flag on raw NTS-KE record (default `true`).
    pub critical: Option<bool>,
    /// Next protocol ID (`0` = NTPv4).
    pub nextproto: Option<u16>,
    /// AEAD algorithm ID (`15` = AES-SIV-CMAC-256).
    pub aead: Option<u16>,
    /// Emit cleartext RFC 8915 record instead of TLS ClientHello.
    pub rawrecord: Option<bool>,
}

impl<'a> NtskeSpec<'a> {
    /// Applies a single parsed `ntske` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("alpn", FieldVal::Str(v)) => self.alpn = Some(*v),
            ("sni", FieldVal::Str(v)) => self.sni = Some(*v),
            ("rectype", FieldVal::U64(v)) => {
                self.rectype = Some(u16::try_from(*v).map_err(|_| "rectype out of range")?)
            }
            ("critical", FieldVal::Bool(v)) => self.critical = Some(*v),
            ("critical", FieldVal::Flag) => self.critical = Some(true),
            ("nextproto", FieldVal::U64(v)) => {
                self.nextproto = Some(u16::try_from(*v).map_err(|_| "nextproto out of range")?)
            }
            ("aead", FieldVal::U64(v)) => {
                self.aead = Some(u16::try_from(*v).map_err(|_| "aead out of range")?)
            }
            ("rawrecord", FieldVal::Bool(v)) => self.rawrecord = Some(*v),
            ("rawrecord", FieldVal::Flag) => self.rawrecord = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
