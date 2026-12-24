//! DMTF DSP0274 Security Protocol and Data Model (SPDM) over MCTP (`msgtype = 0x05`) (`spdm`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;

/// DMTF DSP0274 Security Protocol and Data Model (SPDM) over MCTP (`msgtype = 0x05`) (`spdm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpdmSpec {
    /// Destination Endpoint ID (`0..=255`, default `10`).
    pub dsteid: Option<u8>,
    /// Source Endpoint ID (`0..=255`, default `11`).
    pub srceid: Option<u8>,
    /// SPDM version byte (default `0x10` = 1.0).
    pub spdmver: Option<u8>,
    /// SPDM request/response opcode (default `0x84` GET_VERSION).
    pub reqcode: Option<u8>,
    /// SPDM Param1 byte (default `0`).
    pub param1: Option<u8>,
    /// SPDM Param2 byte (default `0`).
    pub param2: Option<u8>,
}

impl<'a> SpdmSpec {
    /// Applies a single parsed `spdm` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dsteid", FieldVal::U64(v)) => {
                self.dsteid = Some(u8::try_from(*v).map_err(|_| "dsteid out of range")?)
            }
            ("srceid", FieldVal::U64(v)) => {
                self.srceid = Some(u8::try_from(*v).map_err(|_| "srceid out of range")?)
            }
            ("spdmver", FieldVal::U64(v)) => {
                self.spdmver = Some(u8::try_from(*v).map_err(|_| "spdmver out of range")?)
            }
            ("reqcode", FieldVal::U64(v)) => {
                self.reqcode = Some(u8::try_from(*v).map_err(|_| "reqcode out of range")?)
            }
            ("param1", FieldVal::U64(v)) => {
                self.param1 = Some(u8::try_from(*v).map_err(|_| "param1 out of range")?)
            }
            ("param2", FieldVal::U64(v)) => {
                self.param2 = Some(u8::try_from(*v).map_err(|_| "param2 out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
