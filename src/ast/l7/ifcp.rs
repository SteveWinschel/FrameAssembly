//! Internet Fibre Channel Protocol (iFCP) (`ifcp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4172 (TCP port 3420). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Internet Fibre Channel Protocol (iFCP) (`ifcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IfcpSpec {
    /// FC Start-of-Frame word (`sof`, range/enum: `0..4294967295`).
    pub sof: Option<u32>,
    /// FC End-of-Frame word (`eof`, range/enum: `0..4294967295`).
    pub eof: Option<u32>,
}

impl<'a> IfcpSpec {
    /// Applies a single parsed `ifcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sof", FieldVal::U64(v)) => {
                self.sof = Some(u32::try_from(*v).map_err(|_| "sof out of range")?);
            }
            ("eof", FieldVal::U64(v)) => {
                self.eof = Some(u32::try_from(*v).map_err(|_| "eof out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
