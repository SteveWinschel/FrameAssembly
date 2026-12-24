//! DNS over QUIC (DoQ) (`doq`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 9250 (<https://datatracker.ietf.org/doc/html/rfc9250>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DNS over QUIC (DoQ) (`doq`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DoqSpec<'a> {
    /// QUIC v1 version field (`quicver`, range/enum: `1..=1`).
    pub quicver: Option<u32>,
    /// Destination Connection ID (`dcid`, range/enum: `0..20 bytes`).
    pub dcid: Option<Vec<u8>>,
    /// Source Connection ID (`scid`, range/enum: `0..20 bytes`).
    pub scid: Option<Vec<u8>>,
    /// Protected packet number (`pktnum`, range/enum: `0..2^32-1`).
    pub pktnum: Option<u32>,
    /// Logical TLS SNI metadata (`sni`, range/enum: `hostname`).
    pub sni: Option<&'a str>,
    /// RFC 9250 ALPN (`alpn`, range/enum: `doq`).
    pub alpn: Option<&'a str>,
    /// Logical DNS query metadata (`qname`, range/enum: `domain`).
    pub qname: Option<&'a str>,
}

impl<'a> DoqSpec<'a> {
    /// Applies a single parsed `doq` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("quicver", FieldVal::U64(v)) => {
                self.quicver = Some(u32::try_from(*v).map_err(|_| "quicver out of range")?);
            }
            ("dcid", FieldVal::Bytes(v)) => self.dcid = Some(v.clone()),
            ("scid", FieldVal::Bytes(v)) => self.scid = Some(v.clone()),
            ("pktnum", FieldVal::U64(v)) => {
                self.pktnum = Some(u32::try_from(*v).map_err(|_| "pktnum out of range")?);
            }
            ("sni", FieldVal::Str(v)) => self.sni = Some(*v),
            ("alpn", FieldVal::Str(v)) => self.alpn = Some(*v),
            ("qname", FieldVal::Str(v)) => self.qname = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
