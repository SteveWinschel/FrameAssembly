//! Dynamic DNS Tools Protocol (`ddtp`) Abstract Syntax Tree definitions.
//!
//! Standard: DDT Dynamic DNS Tools Protocol v4 (UDP 1052). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Dynamic DNS Tools Protocol (`ddtp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DdtpSpec {
    /// DDTP wire version (1=v4) (`version`, range/enum: `0..2`).
    pub version: Option<u32>,
    /// 0=error, 1=plain, 2=blowfish (`encrypt`, range/enum: `0..2`).
    pub encrypt: Option<u32>,
    /// Registered dynamic DNS host ID (`hostid`, range/enum: `0..4294967295`).
    pub hostid: Option<u32>,
    /// 1=UpdateQuery, 2=UpdateReply, 3=AliveQuery (`msgtype`, range/enum: `1..4`).
    pub msgtype: Option<u32>,
    /// Update opcode (1=offline, 2=online) (`opcode`, range/enum: `0..3`).
    pub opcode: Option<u32>,
    /// Updated client IPv4 address (`ipaddr`, range/enum: `IPv4`).
    pub ipaddr: Option<IpAddr>,
    /// Update reply status code (`status`, range/enum: `0..255`).
    pub status: Option<u32>,
    /// Alive query dummy field (`dummy`, range/enum: `0..4294967295`).
    pub dummy: Option<u32>,
}

impl<'a> DdtpSpec {
    /// Applies a single parsed `ddtp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("encrypt", FieldVal::U64(v)) => {
                self.encrypt = Some(u32::try_from(*v).map_err(|_| "encrypt out of range")?);
            }
            ("hostid", FieldVal::U64(v)) => {
                self.hostid = Some(u32::try_from(*v).map_err(|_| "hostid out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u32::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u32::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("ipaddr", FieldVal::Ip(v)) => self.ipaddr = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u32::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("dummy", FieldVal::U64(v)) => {
                self.dummy = Some(u32::try_from(*v).map_err(|_| "dummy out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
