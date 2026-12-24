//! Fortinet Single Sign-On (FSSO) (`fortinetsso`) Abstract Syntax Tree definitions.
//!
//! Standard: Fortinet FSSO Collector Agent Protocol (UDP 8000). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Fortinet Single Sign-On (FSSO) (`fortinetsso`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FortinetssoSpec<'a> {
    /// Total FSSO message length (`length`, range/enum: `12..65535`).
    pub length: Option<u16>,
    /// Unix event timestamp (`timestamp`, range/enum: `0..4294967295`).
    pub timestamp: Option<u32>,
    /// Logged-on client IPv4 address (`clientip`, range/enum: `IPv4`).
    pub clientip: Option<IpAddr>,
    /// Identity string length (`payloadlen`, range/enum: `0..65523`).
    pub payloadlen: Option<u16>,
    /// NUL-terminated user/domain/group payload (`userstr`, range/enum: `0..512B`).
    pub userstr: Option<&'a str>,
}

impl<'a> FortinetssoSpec<'a> {
    /// Applies a single parsed `fortinetsso` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?);
            }
            ("clientip", FieldVal::Ip(v)) => self.clientip = Some(*v),
            ("payloadlen", FieldVal::U64(v)) => {
                self.payloadlen = Some(u16::try_from(*v).map_err(|_| "payloadlen out of range")?);
            }
            ("userstr", FieldVal::Str(v)) => self.userstr = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
