//! Realtek Layer 2 Protocol (`realtek`) Abstract Syntax Tree definitions.
//!
//! Standard: Realtek Layer 2 Protocols (EtherType 0x8899). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Realtek Layer 2 Protocol (`realtek`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RealtekSpec {
    /// Realtek L2 protocol byte (`proto`, range/enum: `0..255`).
    pub proto: Option<u8>,
}

impl<'a> RealtekSpec {
    /// Applies a single parsed `realtek` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("proto", FieldVal::U64(v)) => {
                self.proto = Some(u8::try_from(*v).map_err(|_| "proto out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
