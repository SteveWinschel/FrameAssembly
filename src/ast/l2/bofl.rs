//! Wellfleet / Nortel Breath of Life (0x8102) (`bofl`) Abstract Syntax Tree definitions.
//!
//! Standard: Wellfleet/Bay/Nortel BOFL (EtherType 0x8102). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Wellfleet / Nortel Breath of Life (0x8102) (`bofl`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BoflSpec {
    /// BOFL PDU type word (0x01010000) (`pdu`, range/enum: `0..4294967295`).
    pub pdu: Option<u32>,
    /// Heartbeat sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
}

impl<'a> BoflSpec {
    /// Applies a single parsed `bofl` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pdu", FieldVal::U64(v)) => {
                self.pdu = Some(u32::try_from(*v).map_err(|_| "pdu out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
