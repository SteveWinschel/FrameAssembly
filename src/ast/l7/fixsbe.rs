//! FIX Simple Binary Encoding (SBE) w/ SOFH (`fixsbe`) Abstract Syntax Tree definitions.
//!
//! Standard: FIX SBE v2 / SOFH v1 (<https://www.fixtrading.org/standards/sbe/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// FIX Simple Binary Encoding (SBE) w/ SOFH (`fixsbe`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FixsbeSpec {
    /// SOFH total message length BE (`msglen`, range/enum: `6..2^32-1`).
    pub msglen: Option<u32>,
    /// Encoding type (0xEB50=SBE LE, 0x50EB=SBE BE) (`enctype`, range/enum: `0xEB50|0x50EB`).
    pub enctype: Option<u16>,
    /// SBE root blockLength (`blocklen`, range/enum: `0..=65535`).
    pub blocklen: Option<u16>,
    /// SBE templateId (`templateid`, range/enum: `0..=65535`).
    pub templateid: Option<u16>,
    /// SBE schemaId (`schemaid`, range/enum: `0..=65535`).
    pub schemaid: Option<u16>,
    /// SBE schema version (`schemaver`, range/enum: `0..=65535`).
    pub schemaver: Option<u16>,
    /// SBE fixed/var payload bytes (`body`, range/enum: `0..4096 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> FixsbeSpec {
    /// Applies a single parsed `fixsbe` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msglen", FieldVal::U64(v)) => {
                self.msglen = Some(u32::try_from(*v).map_err(|_| "msglen out of range")?);
            }
            ("enctype", FieldVal::U64(v)) => {
                self.enctype = Some(u16::try_from(*v).map_err(|_| "enctype out of range")?);
            }
            ("blocklen", FieldVal::U64(v)) => {
                self.blocklen = Some(u16::try_from(*v).map_err(|_| "blocklen out of range")?);
            }
            ("templateid", FieldVal::U64(v)) => {
                self.templateid = Some(u16::try_from(*v).map_err(|_| "templateid out of range")?);
            }
            ("schemaid", FieldVal::U64(v)) => {
                self.schemaid = Some(u16::try_from(*v).map_err(|_| "schemaid out of range")?);
            }
            ("schemaver", FieldVal::U64(v)) => {
                self.schemaver = Some(u16::try_from(*v).map_err(|_| "schemaver out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
