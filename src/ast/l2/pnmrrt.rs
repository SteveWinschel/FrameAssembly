//! PROFINET Media Redundancy Real-Time (`pnmrrt`) Abstract Syntax Tree definitions.
//!
//! Standard: IEC 61158 / PROFINET MRRT (EtherType 0x8892, FrameID 0xFF60). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// PROFINET Media Redundancy Real-Time (`pnmrrt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PnmrrtSpec {
    /// PROFINET MRRT FrameID (`frameid`, range/enum: `0xff60..0xff6f`).
    pub frameid: Option<u16>,
    /// MRRT version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
}

impl<'a> PnmrrtSpec {
    /// Applies a single parsed `pnmrrt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("frameid", FieldVal::U64(v)) => {
                self.frameid = Some(u16::try_from(*v).map_err(|_| "frameid out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
