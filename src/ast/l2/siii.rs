//! SERCOS III Industrial Ethernet (`siii`) Abstract Syntax Tree definitions.
//!
//! Standard: IEC 61158 / SERCOS III (EtherType 0x88CD). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// SERCOS III Industrial Ethernet (`siii`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SiiiSpec {
    /// SERCOS III header control byte (`mstctrl`, range/enum: `0..255`).
    pub mstctrl: Option<u8>,
    /// Communication phase (`phase`, range/enum: `0..15`).
    pub phase: Option<u8>,
}

impl<'a> SiiiSpec {
    /// Applies a single parsed `siii` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("mstctrl", FieldVal::U64(v)) => {
                self.mstctrl = Some(u8::try_from(*v).map_err(|_| "mstctrl out of range")?);
            }
            ("phase", FieldVal::U64(v)) => {
                self.phase = Some(u8::try_from(*v).map_err(|_| "phase out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
