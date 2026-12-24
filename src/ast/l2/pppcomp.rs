//! PPP Compressed Datagram (`pppcomp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1962. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Compressed Datagram (`pppcomp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PppcompSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// Compressed datagram payload (`compbytes`, range/enum: `1..1480B`).
    pub compbytes: Option<Vec<u8>>,
}

impl<'a> PppcompSpec {
    /// Applies a single parsed `pppcomp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("compbytes", FieldVal::Bytes(v)) => self.compbytes = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
