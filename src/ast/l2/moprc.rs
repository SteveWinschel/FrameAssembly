//! DEC MOP Remote Console Service (0x6002) (`moprc`) Abstract Syntax Tree definitions.
//!
//! Standard: DEC Maintenance Operations Protocol v4 (EtherType 0x6002). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DEC MOP Remote Console Service (0x6002) (`moprc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MoprcSpec {
    /// MOP message length (LE) (`moplen`, range/enum: `1..65535`).
    pub moplen: Option<u16>,
    /// Function code (5=RequestID, 7=SystemID, 9=Counters, 13=ReserveConsole) (`mopfunc`, range/enum: `0..255`).
    pub mopfunc: Option<u8>,
    /// Reserved/receipt byte (`mopres`, range/enum: `0..255`).
    pub mopres: Option<u8>,
    /// Console payload or ID parameters (`mopdata`, range/enum: `bytes`).
    pub mopdata: Option<Vec<u8>>,
}

impl<'a> MoprcSpec {
    /// Applies a single parsed `moprc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("moplen", FieldVal::U64(v)) => {
                self.moplen = Some(u16::try_from(*v).map_err(|_| "moplen out of range")?);
            }
            ("mopfunc", FieldVal::U64(v)) => {
                self.mopfunc = Some(u8::try_from(*v).map_err(|_| "mopfunc out of range")?);
            }
            ("mopres", FieldVal::U64(v)) => {
                self.mopres = Some(u8::try_from(*v).map_err(|_| "mopres out of range")?);
            }
            ("mopdata", FieldVal::Bytes(v)) => self.mopdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
