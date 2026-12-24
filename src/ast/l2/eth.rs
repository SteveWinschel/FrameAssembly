//! Raw Ethernet II Frame Fallback (`eth`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.3 Ethernet II (default EtherType 0x88B5 IEEE Local Experimental). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Raw Ethernet II Frame Fallback (`eth`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EthSpec {
    /// Ethernet II EtherType value (`ethertype`, range/enum: `0x0600..0xffff`).
    pub ethertype: Option<u16>,
}

impl<'a> EthSpec {
    /// Applies a single parsed `eth` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ethertype", FieldVal::U64(v)) => {
                self.ethertype = Some(u16::try_from(*v).map_err(|_| "ethertype out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
