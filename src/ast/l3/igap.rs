//! Internet Group Membership Authentication Protocol (`igap`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-hayashi-igap (IGMP message types 0x41/0x42). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use core::net::{IpAddr, Ipv4Addr};

/// Internet Group Membership Authentication Protocol (`igap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IgapSpec {
    /// IGAP message type (0x41=Query, 0x42=Join) (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Multicast group address (`group`, range/enum: `IPv4`).
    pub group: Option<Ipv4Addr>,
}

impl<'a> IgapSpec {
    /// Applies a single parsed `igap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("group", FieldVal::Ip(IpAddr::V4(v))) => self.group = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
