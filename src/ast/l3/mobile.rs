//! IP Mobility Minimal Encapsulation (RFC 2004) (`mobile`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2004 (IANA 55). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// IP Mobility Minimal Encapsulation (RFC 2004) (`mobile`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MobileSpec {
    /// Encapsulated inner IP protocol number (`proto`, range/enum: `0..255`).
    pub proto: Option<u8>,
    /// S bit: include original source IPv4 address (12B vs 8B header) (`srcpresent`, range/enum: `bool`).
    pub srcpresent: Option<bool>,
    /// Reserved 7 bits (`reserved`, range/enum: `0..127`).
    pub reserved: Option<u8>,
    /// RFC 1071 minimal header checksum (auto when 0) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Original destination IPv4 address (`origdst`, range/enum: `ipv4`).
    pub origdst: Option<IpAddr>,
    /// Original source IPv4 address (emitted when srcpresent=true) (`origsrc`, range/enum: `ipv4`).
    pub origsrc: Option<IpAddr>,
}

impl<'a> MobileSpec {
    /// Applies a single parsed `mobile` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("proto", FieldVal::U64(v)) => {
                self.proto = Some(u8::try_from(*v).map_err(|_| "proto out of range")?);
            }
            ("srcpresent", FieldVal::Bool(v)) => self.srcpresent = Some(*v),
            ("srcpresent", FieldVal::Flag) => self.srcpresent = Some(true),
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            ("origdst", FieldVal::Ip(v)) => self.origdst = Some(*v),
            ("origsrc", FieldVal::Ip(v)) => self.origsrc = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
