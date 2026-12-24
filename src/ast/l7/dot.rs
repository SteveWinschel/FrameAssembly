//! DNS over TLS (DoT) (`dot`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 7858 (<https://datatracker.ietf.org/doc/html/rfc7858>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// DNS over TLS (DoT) (`dot`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DotSpec<'a> {
    /// TLS SNI hostname (`sni`, range/enum: `hostname`).
    pub sni: Option<&'a str>,
    /// TLS ALPN identifier (`alpn`, range/enum: `dot`).
    pub alpn: Option<&'a str>,
    /// TLS record version (`recordversion`, range/enum: `0x0301..=0x0304`).
    pub recordversion: Option<u16>,
    /// TLS handshake version (`handshakeversion`, range/enum: `0x0303..=0x0304`).
    pub handshakeversion: Option<u16>,
    /// First offered cipher suite (`ciphersuite`, range/enum: `0..=65535`).
    pub ciphersuite: Option<u16>,
    /// Logical DNS query metadata (`qname`, range/enum: `domain`).
    pub qname: Option<&'a str>,
    /// Logical DNS qtype (`qtype`, range/enum: `A|AAAA|TXT|MX`).
    pub qtype: Option<&'a str>,
}

impl<'a> DotSpec<'a> {
    /// Applies a single parsed `dot` modifier onto this specification.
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
            ("qname", FieldVal::Str(v)) => self.qname = Some(*v),
            ("qtype", FieldVal::Str(v)) => self.qtype = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
