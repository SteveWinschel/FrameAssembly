//! Syslog over TLS (`syslogtls`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5425 (<https://datatracker.ietf.org/doc/html/rfc5425>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Syslog over TLS (`syslogtls`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SyslogtlsSpec<'a> {
    /// TLS SNI hostname (`sni`, range/enum: `hostname`).
    pub sni: Option<&'a str>,
    /// ALPN identifier (`alpn`, range/enum: `ASCII`).
    pub alpn: Option<&'a str>,
    /// TLS record version (`recordversion`, range/enum: `0x0301..=0x0304`).
    pub recordversion: Option<u16>,
    /// TLS handshake version (`handshakeversion`, range/enum: `0x0303..=0x0304`).
    pub handshakeversion: Option<u16>,
    /// First offered cipher suite (`ciphersuite`, range/enum: `0..=65535`).
    pub ciphersuite: Option<u16>,
    /// Optional RFC 5424 PRI (cleartext test mode) (`pri`, range/enum: `0..=191`).
    pub pri: Option<u8>,
    /// Logical syslog message (`msg`, range/enum: `0..1024 bytes`).
    pub msg: Option<&'a str>,
}

impl<'a> SyslogtlsSpec<'a> {
    /// Applies a single parsed `syslogtls` modifier onto this specification.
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
            ("pri", FieldVal::U64(v)) => {
                self.pri = Some(u8::try_from(*v).map_err(|_| "pri out of range")?);
            }
            ("msg", FieldVal::Str(v)) => self.msg = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
