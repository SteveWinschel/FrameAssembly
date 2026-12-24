//! Gemini Protocol (TLS 1.3 ALPN) (`gemini`) Abstract Syntax Tree definitions.
//!
//! Standard: Project Gemini Specification (<https://geminiprotocol.net/docs/specification.gmi>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Gemini Protocol (TLS 1.3 ALPN) (`gemini`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GeminiSpec<'a> {
    /// TLS Server Name Indication (`sni`, range/enum: `hostname`).
    pub sni: Option<&'a str>,
    /// TLS ALPN identifier (`alpn`, range/enum: `ASCII`).
    pub alpn: Option<&'a str>,
    /// TLS record version (`recordversion`, range/enum: `0x0301..=0x0304`).
    pub recordversion: Option<u16>,
    /// TLS handshake version (`handshakeversion`, range/enum: `0x0303..=0x0304`).
    pub handshakeversion: Option<u16>,
    /// First offered cipher suite (`ciphersuite`, range/enum: `0..=65535`).
    pub ciphersuite: Option<u16>,
    /// Logical URI metadata (encrypted on wire) (`uri`, range/enum: `gemini://...`).
    pub uri: Option<&'a str>,
    /// 2-digit Gemini status code (when cleartext test frame) (`status`, range/enum: `10..=69`).
    pub status: Option<u8>,
    /// Gemini META header (`meta`, range/enum: `0..1024 bytes`).
    pub meta: Option<&'a str>,
}

impl<'a> GeminiSpec<'a> {
    /// Applies a single parsed `gemini` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sni", FieldVal::Str(v)) => self.sni = Some(*v),
            ("alpn", FieldVal::Str(v)) => self.alpn = Some(*v),
            ("recordversion", FieldVal::U64(v)) => {
                self.recordversion =
                    Some(u16::try_from(*v).map_err(|_| "recordversion out of range")?);
            }
            ("handshakeversion", FieldVal::U64(v)) => {
                self.handshakeversion =
                    Some(u16::try_from(*v).map_err(|_| "handshakeversion out of range")?);
            }
            ("ciphersuite", FieldVal::U64(v)) => {
                self.ciphersuite = Some(u16::try_from(*v).map_err(|_| "ciphersuite out of range")?);
            }
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u8::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("meta", FieldVal::Str(v)) => self.meta = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
