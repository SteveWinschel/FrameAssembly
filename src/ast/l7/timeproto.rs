//! Time Protocol (RFC 868) (`timeproto`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 868 (Time Protocol, TCP/UDP 37). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Time Protocol (RFC 868) (`timeproto`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TimeprotoSpec {
    /// Seconds since 1900-01-01T00:00:00Z (`timestamp`, range/enum: `0..4294967295`).
    pub timestamp: Option<u32>,
}

impl<'a> TimeprotoSpec {
    /// Applies a single parsed `timeproto` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
