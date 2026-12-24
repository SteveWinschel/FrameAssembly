//! Cisco Web Cache Communication Protocol v2 (WCCP) (`wccp`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-wilson-wrec-wccp-v2-01 (UDP 2048). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Cisco Web Cache Communication Protocol v2 (WCCP) (`wccp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WccpSpec {
    /// Type (10=HERE_I_AM, 11=I_SEE_YOU, 12=REDIRECT_ASSIGN, 13=REMOVAL_QUERY) (`msgtype`, range/enum: `10..15`).
    pub msgtype: Option<u32>,
    /// Shorthand for HERE_I_AM (10) (`hereiam`, range/enum: `bool`).
    pub hereiam: Option<bool>,
    /// Shorthand for I_SEE_YOU (11) (`iseeyou`, range/enum: `bool`).
    pub iseeyou: Option<bool>,
    /// WCCP version (0x0200) (`version`, range/enum: `0x0200..0x0201`).
    pub version: Option<u16>,
    /// Security Info option (0=None, 1=MD5) (`secopt`, range/enum: `0..1`).
    pub secopt: Option<u32>,
    /// Service Type (0=Standard, 1=Dynamic) (`svctype`, range/enum: `0..1`).
    pub svctype: Option<u8>,
    /// Service ID (0=HTTP) (`svcid`, range/enum: `0..255`).
    pub svcid: Option<u8>,
    /// Service priority (`priority`, range/enum: `0..255`).
    pub priority: Option<u8>,
    /// Protocol (0 for well-known services) (`svcproto`, range/enum: `0..255`).
    pub svcproto: Option<u8>,
    /// Service info hash/port flags (`svcflags`, range/enum: `0..4294967295`).
    pub svcflags: Option<u32>,
    /// Web-Cache Identity IP (`wcip`, range/enum: `IPv4`).
    pub wcip: Option<IpAddr>,
    /// Hash revision (`hashrev`, range/enum: `0..65535`).
    pub hashrev: Option<u16>,
    /// Web-Cache weight (`weight`, range/enum: `0..65535`).
    pub weight: Option<u16>,
    /// View change number (`changenum`, range/enum: `0..4294967295`).
    pub changenum: Option<u32>,
}

impl<'a> WccpSpec {
    /// Applies a single parsed `wccp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u32::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("hereiam", FieldVal::Bool(v)) => self.hereiam = Some(*v),
            ("hereiam", FieldVal::Flag) => self.hereiam = Some(true),
            ("iseeyou", FieldVal::Bool(v)) => self.iseeyou = Some(*v),
            ("iseeyou", FieldVal::Flag) => self.iseeyou = Some(true),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("secopt", FieldVal::U64(v)) => {
                self.secopt = Some(u32::try_from(*v).map_err(|_| "secopt out of range")?)
            }
            ("svctype", FieldVal::U64(v)) => {
                self.svctype = Some(u8::try_from(*v).map_err(|_| "svctype out of range")?)
            }
            ("svcid", FieldVal::U64(v)) => {
                self.svcid = Some(u8::try_from(*v).map_err(|_| "svcid out of range")?)
            }
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u8::try_from(*v).map_err(|_| "priority out of range")?)
            }
            ("svcproto", FieldVal::U64(v)) => {
                self.svcproto = Some(u8::try_from(*v).map_err(|_| "svcproto out of range")?)
            }
            ("svcflags", FieldVal::U64(v)) => {
                self.svcflags = Some(u32::try_from(*v).map_err(|_| "svcflags out of range")?)
            }
            ("wcip", FieldVal::Ip(v)) => self.wcip = Some(*v),
            ("hashrev", FieldVal::U64(v)) => {
                self.hashrev = Some(u16::try_from(*v).map_err(|_| "hashrev out of range")?)
            }
            ("weight", FieldVal::U64(v)) => {
                self.weight = Some(u16::try_from(*v).map_err(|_| "weight out of range")?)
            }
            ("changenum", FieldVal::U64(v)) => {
                self.changenum = Some(u32::try_from(*v).map_err(|_| "changenum out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
