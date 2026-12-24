//! Extreme Discovery Protocol (EDP) (`edp`) Abstract Syntax Tree definitions.
//!
//! Standard: Extreme Networks EDP (SNAP 00:E0:2B PID 0x00BB). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Extreme Discovery Protocol (EDP) (`edp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EdpSpec<'a> {
    /// EDP version (1) (`version`, range/enum: `1..255`).
    pub version: Option<u8>,
    /// Reserved header byte (`reserved`, range/enum: `0..255`).
    pub reserved: Option<u8>,
    /// EDP packet length (`length`, range/enum: `16..1492`).
    pub length: Option<u16>,
    /// 16-bit sequence number (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
    /// RFC 1071 ones-complement checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// System MAC ID (8B field with 0000 prefix) (`sysmac`, range/enum: `MAC`).
    pub sysmac: Option<[u8; 6]>,
    /// Optional Display string TLV (0x01) (`display`, range/enum: `ASCII`).
    pub display: Option<&'a str>,
    /// Optional Info TLV (0x02) (`info`, range/enum: `ASCII`).
    pub info: Option<&'a str>,
    /// Optional VLAN name TLV (0x05) (`vlanname`, range/enum: `ASCII`).
    pub vlanname: Option<&'a str>,
    /// Optional VLAN tag in VLAN TLV (`vlantag`, range/enum: `0..4095`).
    pub vlantag: Option<u16>,
    /// Optional ESRP IP address TLV (`esrpip`, range/enum: `IPv4`).
    pub esrpip: Option<IpAddr>,
    /// Append Null terminator TLV (0x99) (`nulltlv`, range/enum: `bool`).
    pub nulltlv: Option<bool>,
}

impl<'a> EdpSpec<'a> {
    /// Applies a single parsed `edp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?)
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("sysmac", FieldVal::Mac(v)) => self.sysmac = Some(*v),
            ("display", FieldVal::Str(v)) => self.display = Some(*v),
            ("info", FieldVal::Str(v)) => self.info = Some(*v),
            ("vlanname", FieldVal::Str(v)) => self.vlanname = Some(*v),
            ("vlantag", FieldVal::U64(v)) => {
                self.vlantag = Some(u16::try_from(*v).map_err(|_| "vlantag out of range")?)
            }
            ("esrpip", FieldVal::Ip(v)) => self.esrpip = Some(*v),
            ("nulltlv", FieldVal::Bool(v)) => self.nulltlv = Some(*v),
            ("nulltlv", FieldVal::Flag) => self.nulltlv = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
