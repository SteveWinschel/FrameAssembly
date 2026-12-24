//! Aruba Discovery Protocol (ADP) (`arubaadp`) Abstract Syntax Tree definitions.
//!
//! Standard: Aruba ADP (UDP 8200). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Aruba Discovery Protocol (ADP) (`arubaadp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ArubaadpSpec<'a> {
    /// ADP version (2) (`version`, range/enum: `1..255`).
    pub version: Option<u8>,
    /// Opcode (1=Request, 2=Reply) (`opcode`, range/enum: `1..2`).
    pub opcode: Option<u8>,
    /// Shorthand for Request (1) (`request`, range/enum: `bool`).
    pub request: Option<bool>,
    /// Shorthand for Reply (2) (`reply`, range/enum: `bool`).
    pub reply: Option<bool>,
    /// Payload/option length (`length`, range/enum: `0..65535`).
    pub length: Option<u16>,
    /// ADP flags (`flags`, range/enum: `0..65535`).
    pub flags: Option<u16>,
    /// Sequence/transaction number (`seqno`, range/enum: `0..65535`).
    pub seqno: Option<u16>,
    /// AP MAC address (`apmac`, range/enum: `MAC`).
    pub apmac: Option<[u8; 6]>,
    /// Controller/master switch IP in Reply (`switchip`, range/enum: `IPv4`).
    pub switchip: Option<IpAddr>,
    /// Optional discovery domain string (`domain`, range/enum: `ASCII`).
    pub domain: Option<&'a str>,
}

impl<'a> ArubaadpSpec<'a> {
    /// Applies a single parsed `arubaadp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("request", FieldVal::Bool(v)) => self.request = Some(*v),
            ("request", FieldVal::Flag) => self.request = Some(true),
            ("reply", FieldVal::Bool(v)) => self.reply = Some(*v),
            ("reply", FieldVal::Flag) => self.reply = Some(true),
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u16::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("apmac", FieldVal::Mac(v)) => self.apmac = Some(*v),
            ("switchip", FieldVal::Ip(v)) => self.switchip = Some(*v),
            ("domain", FieldVal::Str(v)) => self.domain = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
