//! Broadcom/Bosch BRP Protocol (`brp`) Abstract Syntax Tree definitions.
//!
//! Standard: Wireshark BRP UDP Dissector (packet-brp.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Broadcom/Bosch BRP Protocol (`brp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BrpSpec {
    /// BRP message type (`brptype`, range/enum: `0..255`).
    pub brptype: Option<u8>,
    /// Transaction ID (`trans`, range/enum: `0..255`).
    pub trans: Option<u8>,
    /// Protocol version (`ver`, range/enum: `0..255`).
    pub ver: Option<u8>,
    /// Status code (`stat`, range/enum: `0..255`).
    pub stat: Option<u8>,
    /// Source IP field (`srcip`, range/enum: `IPv4`).
    pub srcip: Option<IpAddr>,
    /// Destination IP field (`dstip`, range/enum: `IPv4`).
    pub dstip: Option<IpAddr>,
    /// BRP body bytes (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> BrpSpec {
    /// Applies a single parsed `brp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("brptype", FieldVal::U64(v)) => {
                self.brptype = Some(u8::try_from(*v).map_err(|_| "brptype out of range")?);
            }
            ("trans", FieldVal::U64(v)) => {
                self.trans = Some(u8::try_from(*v).map_err(|_| "trans out of range")?);
            }
            ("ver", FieldVal::U64(v)) => {
                self.ver = Some(u8::try_from(*v).map_err(|_| "ver out of range")?);
            }
            ("stat", FieldVal::U64(v)) => {
                self.stat = Some(u8::try_from(*v).map_err(|_| "stat out of range")?);
            }
            ("srcip", FieldVal::Ip(v)) => self.srcip = Some(*v),
            ("dstip", FieldVal::Ip(v)) => self.dstip = Some(*v),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
