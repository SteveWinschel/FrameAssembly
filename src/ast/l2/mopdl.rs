//! DEC MOP Dump/Load Service (0x6001) (`mopdl`) Abstract Syntax Tree definitions.
//!
//! Standard: DEC Maintenance Operations Protocol v4 (EtherType 0x6001). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// DEC MOP Dump/Load Service (0x6001) (`mopdl`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MopdlSpec {
    /// MOP message length (LE) (`moplen`, range/enum: `1..65535`).
    pub moplen: Option<u16>,
    /// MOP function code (8=RequestProgram, 10=MemoryLoad, 12=RequestDump) (`mopfunc`, range/enum: `0..255`).
    pub mopfunc: Option<u8>,
    /// Device type code (`mopdev`, range/enum: `0..255`).
    pub mopdev: Option<u8>,
    /// Format version (`mopver`, range/enum: `0..255`).
    pub mopver: Option<u8>,
}

impl<'a> MopdlSpec {
    /// Applies a single parsed `mopdl` modifier onto this specification.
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
            ("mopdev", FieldVal::U64(v)) => {
                self.mopdev = Some(u8::try_from(*v).map_err(|_| "mopdev out of range")?);
            }
            ("mopver", FieldVal::U64(v)) => {
                self.mopver = Some(u8::try_from(*v).map_err(|_| "mopver out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
