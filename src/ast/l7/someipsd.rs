//! AUTOSAR SOME/IP Service Discovery (`0xFFFF8100`, UDP 30490) (`someipsd`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;

/// AUTOSAR SOME/IP Service Discovery (`0xFFFF8100`, UDP 30490) (`someipsd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SomeipsdSpec {
    /// SD entry type (`0` Find, `1` Offer, `6` Subscribe).
    pub entrytype: Option<u8>,
    /// SD entry Service ID (default `0x1234`).
    pub serviceid: Option<u16>,
    /// SD entry Instance ID (default `0xFFFF`).
    pub instanceid: Option<u16>,
    /// SD entry Major Version (default `1`).
    pub majorver: Option<u8>,
    /// SD entry 24-bit TTL (default `0xFFFFFF`).
    pub ttl: Option<u32>,
    /// SD entry Minor Version (default `0xFFFFFFFF`).
    pub minorver: Option<u32>,
    /// SD header flags (default `0xC0`).
    pub flags: Option<u8>,
    /// Optional IPv4 Endpoint Option address.
    pub endpointip: Option<core::net::Ipv4Addr>,
    /// Optional IPv4 Endpoint Option port (default `30509`).
    pub endpointport: Option<u16>,
}

impl<'a> SomeipsdSpec {
    /// Applies a single parsed `someipsd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("entrytype", FieldVal::U64(v)) => {
                self.entrytype = Some(u8::try_from(*v).map_err(|_| "entrytype out of range")?)
            }
            ("serviceid", FieldVal::U64(v)) => {
                self.serviceid = Some(u16::try_from(*v).map_err(|_| "serviceid out of range")?)
            }
            ("instanceid", FieldVal::U64(v)) => {
                self.instanceid = Some(u16::try_from(*v).map_err(|_| "instanceid out of range")?)
            }
            ("majorver", FieldVal::U64(v)) => {
                self.majorver = Some(u8::try_from(*v).map_err(|_| "majorver out of range")?)
            }
            ("ttl", FieldVal::U64(v)) => {
                self.ttl = Some(u32::try_from(*v).map_err(|_| "ttl out of range")?)
            }
            ("minorver", FieldVal::U64(v)) => {
                self.minorver = Some(u32::try_from(*v).map_err(|_| "minorver out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("endpointip", FieldVal::Ip(core::net::IpAddr::V4(v))) => self.endpointip = Some(*v),
            ("endpointport", FieldVal::U64(v)) => {
                self.endpointport =
                    Some(u16::try_from(*v).map_err(|_| "endpointport out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
