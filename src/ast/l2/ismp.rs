//! Cabletron / Enterasys InterSwitch Message Protocol (ISMP) (`ismp`) Abstract Syntax Tree definitions.
//!
//! Standard: Cabletron ISMP Wire Format (0x81FD). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Cabletron / Enterasys InterSwitch Message Protocol (ISMP) (`ismp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IsmpSpec {
    /// ISMP version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// ISMP message type (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Sequence number (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// Message code/auth length (`code`, range/enum: `0..65535`).
    pub code: Option<u16>,
    /// Embedded EDP version when present (`edpver`, range/enum: `0..255`).
    pub edpver: Option<u8>,
    /// Embedded EDP type (`edptype`, range/enum: `0..255`).
    pub edptype: Option<u8>,
    /// Hold time (`holdtime`, range/enum: `0..65535`).
    pub holdtime: Option<u16>,
    /// Optional switch IP (`ipaddr`, range/enum: `IPv4`).
    pub ipaddr: Option<IpAddr>,
    /// Optional VLAN ID (`vlanid`, range/enum: `0..4095`).
    pub vlanid: Option<u16>,
    /// Trailing pad bytes (`padlen`, range/enum: `0..255`).
    pub padlen: Option<u8>,
}

impl<'a> IsmpSpec {
    /// Applies a single parsed `ismp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?)
            }
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u16::try_from(*v).map_err(|_| "code out of range")?)
            }
            ("edpver", FieldVal::U64(v)) => {
                self.edpver = Some(u8::try_from(*v).map_err(|_| "edpver out of range")?)
            }
            ("edptype", FieldVal::U64(v)) => {
                self.edptype = Some(u8::try_from(*v).map_err(|_| "edptype out of range")?)
            }
            ("holdtime", FieldVal::U64(v)) => {
                self.holdtime = Some(u16::try_from(*v).map_err(|_| "holdtime out of range")?)
            }
            ("ipaddr", FieldVal::Ip(v)) => self.ipaddr = Some(*v),
            ("vlanid", FieldVal::U64(v)) => {
                self.vlanid = Some(u16::try_from(*v).map_err(|_| "vlanid out of range")?)
            }
            ("padlen", FieldVal::U64(v)) => {
                self.padlen = Some(u8::try_from(*v).map_err(|_| "padlen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
