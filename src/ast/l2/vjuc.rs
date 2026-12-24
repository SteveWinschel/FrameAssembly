//! PPP Van Jacobson Uncompressed TCP/IP (`vjuc`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1144. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Van Jacobson Uncompressed TCP/IP (`vjuc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VjucSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// Connection ID carried in IP proto field (`conn`, range/enum: `0..255`).
    pub conn: Option<u8>,
    /// Uncompressed IPv4+TCP header template (`hdrhex`, range/enum: `20..1470B`).
    pub hdrhex: Option<Vec<u8>>,
}

impl<'a> VjucSpec {
    /// Applies a single parsed `vjuc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("conn", FieldVal::U64(v)) => {
                self.conn = Some(u8::try_from(*v).map_err(|_| "conn out of range")?);
            }
            ("hdrhex", FieldVal::Bytes(v)) => self.hdrhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
