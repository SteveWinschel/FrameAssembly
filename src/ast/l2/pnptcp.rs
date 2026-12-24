//! PROFINET Precision Transparent Clock Protocol (`pnptcp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEC 61158 / PROFINET PTCP (EtherType 0x8892, FrameID 0xFF00..0xFF4F). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// PROFINET Precision Transparent Clock Protocol (`pnptcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PnptcpSpec {
    /// PROFINET PTCP FrameID (`frameid`, range/enum: `0xff00..0xff4f`).
    pub frameid: Option<u16>,
}

impl<'a> PnptcpSpec {
    /// Applies a single parsed `pnptcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("frameid", FieldVal::U64(v)) => {
                self.frameid = Some(u16::try_from(*v).map_err(|_| "frameid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
