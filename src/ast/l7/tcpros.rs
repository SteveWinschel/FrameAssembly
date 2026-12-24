//! ROS 1 TCPROS Transport Protocol (`tcpros`) Abstract Syntax Tree definitions.
//!
//! Standard: ROS 1 TCPROS Specification (wiki.ros.org/ROS/TCPROS). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ROS 1 TCPROS Transport Protocol (`tcpros`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TcprosSpec<'a> {
    /// Little-endian connection header length (`headerlen`, range/enum: `4..65535`).
    pub headerlen: Option<u32>,
    /// Little-endian field length (`fieldlen`, range/enum: `1..65535`).
    pub fieldlen: Option<u32>,
    /// TCPROS connection header field (`field`, range/enum: `key=value ASCII`).
    pub field: Option<&'a str>,
    /// Additional key=value fields or serialized ROS message (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> TcprosSpec<'a> {
    /// Applies a single parsed `tcpros` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("headerlen", FieldVal::U64(v)) => {
                self.headerlen = Some(u32::try_from(*v).map_err(|_| "headerlen out of range")?);
            }
            ("fieldlen", FieldVal::U64(v)) => {
                self.fieldlen = Some(u32::try_from(*v).map_err(|_| "fieldlen out of range")?);
            }
            ("field", FieldVal::Str(v)) => self.field = Some(*v),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
