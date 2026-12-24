//! ENEA LINX Inter-Process Communication (0x8911) (`linx`) Abstract Syntax Tree definitions.
//!
//! Standard: ENEA LINX Ethernet CM (EtherType 0x8911). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ENEA LINX Inter-Process Communication (0x8911) (`linx`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinxSpec {
    /// LINX header control word (`hdrword`, range/enum: `0..65535`).
    pub hdrword: Option<u16>,
    /// LINX message payload (`linxdata`, range/enum: `bytes`).
    pub linxdata: Option<Vec<u8>>,
}

impl<'a> LinxSpec {
    /// Applies a single parsed `linx` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hdrword", FieldVal::U64(v)) => {
                self.hdrword = Some(u16::try_from(*v).map_err(|_| "hdrword out of range")?);
            }
            ("linxdata", FieldVal::Bytes(v)) => self.linxdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
