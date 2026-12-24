//! Mesh Link Establishment (Thread / OpenThread) (`mle`) Abstract Syntax Tree definitions.
//!
//! Standard: Thread Specification / draft-kelsey-intarea-mesh-link-establishment (UDP 19788 over 6LoWPAN/ZEP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Mesh Link Establishment (Thread / OpenThread) (`mle`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MleSpec {
    /// MLE command code (`cmd`, range/enum: `0..255`).
    pub cmd: Option<u8>,
    /// Security suite byte (0xFF=unencrypted) (`sechdr`, range/enum: `0..255`).
    pub sechdr: Option<u8>,
}

impl<'a> MleSpec {
    /// Applies a single parsed `mle` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?);
            }
            ("sechdr", FieldVal::U64(v)) => {
                self.sechdr = Some(u8::try_from(*v).map_err(|_| "sechdr out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
