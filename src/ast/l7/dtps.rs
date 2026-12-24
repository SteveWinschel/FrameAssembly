//! DOF Tunnel Protocol Stack (`dtps`) Abstract Syntax Tree definitions.
//!
//! Standard: OpenDOF Tunnel Protocol v0 (TCP 8567). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DOF Tunnel Protocol Stack (`dtps`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DtpsSpec {
    /// DOF tunnel protocol version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Tunnel frame body length (`length`, range/enum: `0..65535`).
    pub length: Option<u16>,
    /// Encapsulated DOF PDU bytes (`data`, range/enum: `0..1400B`).
    pub data: Option<Vec<u8>>,
}

impl<'a> DtpsSpec {
    /// Applies a single parsed `dtps` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
