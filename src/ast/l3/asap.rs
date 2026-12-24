//! Aggregate Server Access Protocol (RSerPool ASAP) (`asap`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5352. Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Aggregate Server Access Protocol (RSerPool ASAP) (`asap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AsapSpec<'a> {
    /// Type (1=Reg, 2=Dereg, 3=RegResp, 5=HandleRes, 7=Keepalive) (`msgtype`, range/enum: `1..12`).
    pub msgtype: Option<u8>,
    /// Shorthand for Registration (1) (`reg`, range/enum: `bool`).
    pub reg: Option<bool>,
    /// Shorthand for Deregistration (2) (`dereg`, range/enum: `bool`).
    pub dereg: Option<bool>,
    /// Shorthand for Registration Response (3) (`regresp`, range/enum: `bool`).
    pub regresp: Option<bool>,
    /// Shorthand for Handle Resolution (5) (`hres`, range/enum: `bool`).
    pub hres: Option<bool>,
    /// Shorthand for Endpoint Keep-Alive (7) (`keepalive`, range/enum: `bool`).
    pub keepalive: Option<bool>,
    /// Message flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Message length (`length`, range/enum: `4..65535`).
    pub length: Option<u16>,
    /// Optional Pool Handle parameter (`poolhandle`, range/enum: `ASCII`).
    pub poolhandle: Option<&'a str>,
    /// Optional Pool Element ID (`peid`, range/enum: `0..4294967295`).
    pub peid: Option<u32>,
    /// Optional IPv4 Transport parameter (`peip`, range/enum: `IPv4`).
    pub peip: Option<IpAddr>,
    /// Optional transport port parameter (`peport`, range/enum: `0..65535`).
    pub peport: Option<u16>,
}

impl<'a> AsapSpec<'a> {
    /// Applies a single parsed `asap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("reg", FieldVal::Bool(v)) => self.reg = Some(*v),
            ("reg", FieldVal::Flag) => self.reg = Some(true),
            ("dereg", FieldVal::Bool(v)) => self.dereg = Some(*v),
            ("dereg", FieldVal::Flag) => self.dereg = Some(true),
            ("regresp", FieldVal::Bool(v)) => self.regresp = Some(*v),
            ("regresp", FieldVal::Flag) => self.regresp = Some(true),
            ("hres", FieldVal::Bool(v)) => self.hres = Some(*v),
            ("hres", FieldVal::Flag) => self.hres = Some(true),
            ("keepalive", FieldVal::Bool(v)) => self.keepalive = Some(*v),
            ("keepalive", FieldVal::Flag) => self.keepalive = Some(true),
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("poolhandle", FieldVal::Str(v)) => self.poolhandle = Some(*v),
            ("peid", FieldVal::U64(v)) => {
                self.peid = Some(u32::try_from(*v).map_err(|_| "peid out of range")?)
            }
            ("peip", FieldVal::Ip(v)) => self.peip = Some(*v),
            ("peport", FieldVal::U64(v)) => {
                self.peport = Some(u16::try_from(*v).map_err(|_| "peport out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
