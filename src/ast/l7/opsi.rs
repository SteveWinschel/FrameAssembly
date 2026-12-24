//! Open Policy Service Interface (OPSI) (`opsi`) Abstract Syntax Tree definitions.
//!
//! Standard: OPSI RADIUS-like telecom policy control spec (Wireshark packet-opsi.c). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use core::net::{IpAddr, Ipv4Addr};

/// Open Policy Service Interface (OPSI) (`opsi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpsiSpec<'a> {
    /// OPSI major version (`major`, range/enum: `1..255`).
    pub major: Option<u8>,
    /// OPSI minor version (`minor`, range/enum: `0..255`).
    pub minor: Option<u8>,
    /// OPSI message opcode (`opcode`, range/enum: `1..255`).
    pub opcode: Option<u8>,
    /// OPSI policy hook ID (`hook`, range/enum: `0..255`).
    pub hook: Option<u8>,
    /// Total OPSI packet length (`length`, range/enum: `8..65535`).
    pub length: Option<u16>,
    /// OPSI session identifier (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// Optional User-Name attribute (`username`, range/enum: `0..253 bytes`).
    pub username: Option<&'a str>,
    /// Optional NAS-IP-Address attribute (`nasip`, range/enum: `IPv4`).
    pub nasip: Option<Ipv4Addr>,
}

impl<'a> OpsiSpec<'a> {
    /// Applies a single parsed `opsi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("major", FieldVal::U64(v)) => {
                self.major = Some(u8::try_from(*v).map_err(|_| "major out of range")?);
            }
            ("minor", FieldVal::U64(v)) => {
                self.minor = Some(u8::try_from(*v).map_err(|_| "minor out of range")?);
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("hook", FieldVal::U64(v)) => {
                self.hook = Some(u8::try_from(*v).map_err(|_| "hook out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("username", FieldVal::Str(v)) => self.username = Some(*v),
            ("nasip", FieldVal::Ip(IpAddr::V4(v))) => self.nasip = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
