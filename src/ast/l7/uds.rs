//! ISO 14229-1 Unified Diagnostic Services (UDS over DoIP ISO 13400-2) (`uds`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ISO 14229-1 Unified Diagnostic Services (UDS over DoIP ISO 13400-2) (`uds`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UdsSpec {
    /// UDS Service ID (default `0x10` DiagnosticSessionControl).
    pub sid: Option<u8>,
    /// UDS sub-function byte (default `0x01`).
    pub subfunc: Option<u8>,
    /// DoIP source logical address (default `0x0E80`).
    pub sa: Option<u16>,
    /// DoIP target logical address (default `0x0001`).
    pub ta: Option<u16>,
    /// Optional trailing UDS parameter bytes.
    pub data: Option<Vec<u8>>,
}

impl<'a> UdsSpec {
    /// Applies a single parsed `uds` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sid", FieldVal::U64(v)) => {
                self.sid = Some(u8::try_from(*v).map_err(|_| "sid out of range")?)
            }
            ("subfunc", FieldVal::U64(v)) => {
                self.subfunc = Some(u8::try_from(*v).map_err(|_| "subfunc out of range")?)
            }
            ("sa", FieldVal::U64(v)) => {
                self.sa = Some(u16::try_from(*v).map_err(|_| "sa out of range")?)
            }
            ("ta", FieldVal::U64(v)) => {
                self.ta = Some(u16::try_from(*v).map_err(|_| "ta out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
