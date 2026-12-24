//! Fortinet FGCP Cluster Session Sync (`fgcpsess`) Abstract Syntax Tree definitions.
//!
//! Standard: Fortinet FortiGate Cluster Protocol Session Sync (EtherType 0x8893). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Fortinet FGCP Cluster Session Sync (`fgcpsess`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FgcpsessSpec {
    /// FGCP session sync magic (`magic`, range/enum: `0..65535`).
    pub magic: Option<u16>,
    /// Session sync record type (`sesstype`, range/enum: `0..65535`).
    pub sesstype: Option<u16>,
    /// Encapsulated IPv4 session packet (`innerip`, range/enum: `20..1460B`).
    pub innerip: Option<Vec<u8>>,
}

impl<'a> FgcpsessSpec {
    /// Applies a single parsed `fgcpsess` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u16::try_from(*v).map_err(|_| "magic out of range")?);
            }
            ("sesstype", FieldVal::U64(v)) => {
                self.sesstype = Some(u16::try_from(*v).map_err(|_| "sesstype out of range")?);
            }
            ("innerip", FieldVal::Bytes(v)) => self.innerip = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
