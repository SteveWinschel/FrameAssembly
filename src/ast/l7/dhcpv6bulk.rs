//! DHCPv6 Bulk Leasequery Protocol (`dhcpv6bulk`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5460 DHCPv6 Bulk Leasequery (TCP 547). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DHCPv6 Bulk Leasequery Protocol (`dhcpv6bulk`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dhcpv6bulkSpec {
    /// TCP length prefix of DHCPv6 message (`size`, range/enum: `4..65535`).
    pub size: Option<u16>,
    /// 14=LEASEQUERY, 15=REPLY, 16=DATA, 17=DONE (`msgtype`, range/enum: `14..17`).
    pub msgtype: Option<u8>,
    /// Reserved byte (`reserved`, range/enum: `0..255`).
    pub reserved: Option<u8>,
    /// 24-bit transaction ID (`xid`, range/enum: `0..16777215`).
    pub xid: Option<u32>,
    /// DHCPv6 query/reply option TLVs (`options`, range/enum: `0..1400B`).
    pub options: Option<Vec<u8>>,
}

impl<'a> Dhcpv6bulkSpec {
    /// Applies a single parsed `dhcpv6bulk` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("size", FieldVal::U64(v)) => {
                self.size = Some(u16::try_from(*v).map_err(|_| "size out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?);
            }
            ("xid", FieldVal::U64(v)) => {
                self.xid = Some(u32::try_from(*v).map_err(|_| "xid out of range")?);
            }
            ("options", FieldVal::Bytes(v)) => self.options = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
