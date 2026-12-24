//! Cisco MetaData (TrustSec CMD / SGT) (`ciscometadata`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco TrustSec SGT MetaData Header (0x8909). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Cisco MetaData (TrustSec CMD / SGT) (`ciscometadata`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CiscometadataSpec {
    /// CMD version (1) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Header length in units (`length`, range/enum: `1..255`).
    pub length: Option<u8>,
    /// Option type (1 = SGT) (`opttype`, range/enum: `0..65535`).
    pub opttype: Option<u16>,
    /// 16-bit Security Group Tag (`sgt`, range/enum: `0..65535`).
    pub sgt: Option<u16>,
    /// Encapsulated EtherType (`innerethertype`, range/enum: `0..65535`).
    pub innerethertype: Option<u16>,
    /// Inner IPv4 source address (`innersrcip`, range/enum: `IPv4`).
    pub innersrcip: Option<IpAddr>,
    /// Inner IPv4 destination address (`innerdstip`, range/enum: `IPv4`).
    pub innerdstip: Option<IpAddr>,
    /// Inner IP protocol number (`innerproto`, range/enum: `0..255`).
    pub innerproto: Option<u8>,
    /// Inner L4 source port (`innersport`, range/enum: `0..65535`).
    pub innersport: Option<u16>,
    /// Inner L4 destination port (`innerdport`, range/enum: `0..65535`).
    pub innerdport: Option<u16>,
}

impl<'a> CiscometadataSpec {
    /// Applies a single parsed `ciscometadata` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u8::try_from(*v).map_err(|_| "length out of range")?)
            }
            ("opttype", FieldVal::U64(v)) => {
                self.opttype = Some(u16::try_from(*v).map_err(|_| "opttype out of range")?)
            }
            ("sgt", FieldVal::U64(v)) => {
                self.sgt = Some(u16::try_from(*v).map_err(|_| "sgt out of range")?)
            }
            ("innerethertype", FieldVal::U64(v)) => {
                self.innerethertype =
                    Some(u16::try_from(*v).map_err(|_| "innerethertype out of range")?)
            }
            ("innersrcip", FieldVal::Ip(v)) => self.innersrcip = Some(*v),
            ("innerdstip", FieldVal::Ip(v)) => self.innerdstip = Some(*v),
            ("innerproto", FieldVal::U64(v)) => {
                self.innerproto = Some(u8::try_from(*v).map_err(|_| "innerproto out of range")?)
            }
            ("innersport", FieldVal::U64(v)) => {
                self.innersport = Some(u16::try_from(*v).map_err(|_| "innersport out of range")?)
            }
            ("innerdport", FieldVal::U64(v)) => {
                self.innerdport = Some(u16::try_from(*v).map_err(|_| "innerdport out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
