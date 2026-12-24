//! IBM Remote Program Load over LLC (SAP 0xFC) (`rplllc`) Abstract Syntax Tree definitions.
//!
//! Standard: IBM RPL (DSAP/SSAP 0xFC). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IBM Remote Program Load over LLC (SAP 0xFC) (`rplllc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RplllcSpec {
    /// RPL frame length (`rpllen`, range/enum: `4..65535`).
    pub rpllen: Option<u16>,
    /// RPL command (1=FIND, 2=FOUND, 4=SEND.FILE.REQ) (`rplcmd`, range/enum: `0..65535`).
    pub rplcmd: Option<u16>,
    /// RPL command vectors/data (`rpldata`, range/enum: `bytes`).
    pub rpldata: Option<Vec<u8>>,
}

impl<'a> RplllcSpec {
    /// Applies a single parsed `rplllc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rpllen", FieldVal::U64(v)) => {
                self.rpllen = Some(u16::try_from(*v).map_err(|_| "rpllen out of range")?);
            }
            ("rplcmd", FieldVal::U64(v)) => {
                self.rplcmd = Some(u16::try_from(*v).map_err(|_| "rplcmd out of range")?);
            }
            ("rpldata", FieldVal::Bytes(v)) => self.rpldata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
