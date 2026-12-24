//! Versatile Message Transaction Protocol (VMTP) (`vmtp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1045 (IANA 81). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Versatile Message Transaction Protocol (VMTP) (`vmtp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VmtpSpec {
    /// 64-bit client entity identifier (`clientid`, range/enum: `0..18446744073709551615`).
    pub clientid: Option<u64>,
    /// Transaction identifier (`transid`, range/enum: `0..4294967295`).
    pub transid: Option<u32>,
    /// Packet delivery mask (`dlvrmask`, range/enum: `0..4294967295`).
    pub dlvrmask: Option<u32>,
    /// Control flags word (`control`, range/enum: `0..4294967295`).
    pub control: Option<u32>,
    /// VMTP request/response code (`code`, range/enum: `0..4294967295`).
    pub code: Option<u32>,
}

impl<'a> VmtpSpec {
    /// Applies a single parsed `vmtp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("clientid", FieldVal::U64(v)) => self.clientid = Some(*v),
            ("transid", FieldVal::U64(v)) => {
                self.transid = Some(u32::try_from(*v).map_err(|_| "transid out of range")?);
            }
            ("dlvrmask", FieldVal::U64(v)) => {
                self.dlvrmask = Some(u32::try_from(*v).map_err(|_| "dlvrmask out of range")?);
            }
            ("control", FieldVal::U64(v)) => {
                self.control = Some(u32::try_from(*v).map_err(|_| "control out of range")?);
            }
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u32::try_from(*v).map_err(|_| "code out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
