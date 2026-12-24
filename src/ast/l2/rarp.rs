//! Reverse Address Resolution Protocol (RARP) (`rarp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 903 (EtherType 0x8035). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Reverse Address Resolution Protocol (RARP) (`rarp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RarpSpec {
    /// Hardware type (1=Ethernet) (`htype`, range/enum: `1..65535`).
    pub htype: Option<u16>,
    /// Protocol type (0x0800=IPv4) (`ptype`, range/enum: `0..65535`).
    pub ptype: Option<u16>,
    /// Hardware address length (`hlen`, range/enum: `1..255`).
    pub hlen: Option<u8>,
    /// Protocol address length (`plen`, range/enum: `1..255`).
    pub plen: Option<u8>,
    /// RARP operation (3=Request, 4=Reply) (`opcode`, range/enum: `3..4`).
    pub opcode: Option<u16>,
    /// Sender hardware address (`sendermac`, range/enum: `mac`).
    pub sendermac: Option<[u8; 6]>,
    /// Sender protocol address (`senderip`, range/enum: `ipv4`).
    pub senderip: Option<IpAddr>,
    /// Target hardware address (`targetmac`, range/enum: `mac`).
    pub targetmac: Option<[u8; 6]>,
    /// Target protocol address (`targetip`, range/enum: `ipv4`).
    pub targetip: Option<IpAddr>,
}

impl<'a> RarpSpec {
    /// Applies a single parsed `rarp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("htype", FieldVal::U64(v)) => {
                self.htype = Some(u16::try_from(*v).map_err(|_| "htype out of range")?);
            }
            ("ptype", FieldVal::U64(v)) => {
                self.ptype = Some(u16::try_from(*v).map_err(|_| "ptype out of range")?);
            }
            ("hlen", FieldVal::U64(v)) => {
                self.hlen = Some(u8::try_from(*v).map_err(|_| "hlen out of range")?);
            }
            ("plen", FieldVal::U64(v)) => {
                self.plen = Some(u8::try_from(*v).map_err(|_| "plen out of range")?);
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u16::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("sendermac", FieldVal::Mac(v)) => self.sendermac = Some(*v),
            ("senderip", FieldVal::Ip(v)) => self.senderip = Some(*v),
            ("targetmac", FieldVal::Mac(v)) => self.targetmac = Some(*v),
            ("targetip", FieldVal::Ip(v)) => self.targetip = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
