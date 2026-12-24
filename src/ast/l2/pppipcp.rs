//! PPP IP Control Protocol (`pppipcp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1332. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr};

/// PPP IP Control Protocol (`pppipcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PppipcpSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// IPCP Code (`code`, range/enum: `1..7`).
    pub code: Option<u8>,
    /// Identifier (`ident`, range/enum: `0..255`).
    pub ident: Option<u8>,
    /// IP-Address option (type 3) (`ipaddr`, range/enum: `IPv4`).
    pub ipaddr: Option<Ipv4Addr>,
    /// Primary DNS Server option (type 129) (`pridns`, range/enum: `IPv4`).
    pub pridns: Option<Ipv4Addr>,
    /// Secondary DNS Server option (type 131) (`secdns`, range/enum: `IPv4`).
    pub secdns: Option<Ipv4Addr>,
    /// Additional IPCP options (`optdata`, range/enum: `0..250B`).
    pub optdata: Option<Vec<u8>>,
}

impl<'a> PppipcpSpec {
    /// Applies a single parsed `pppipcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u8::try_from(*v).map_err(|_| "code out of range")?);
            }
            ("ident", FieldVal::U64(v)) => {
                self.ident = Some(u8::try_from(*v).map_err(|_| "ident out of range")?);
            }
            ("ipaddr", FieldVal::Ip(IpAddr::V4(v))) => self.ipaddr = Some(*v),
            ("pridns", FieldVal::Ip(IpAddr::V4(v))) => self.pridns = Some(*v),
            ("secdns", FieldVal::Ip(IpAddr::V4(v))) => self.secdns = Some(*v),
            ("optdata", FieldVal::Bytes(v)) => self.optdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
