//! IEEE 1722 Non-Time-Synchronous Control Format (`ntscf`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 1722-2016 Clause 9.3 (AVTP subtype 0x82). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IEEE 1722 Non-Time-Synchronous Control Format (`ntscf`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NtscfSpec {
    /// NTSCF sequence number (`seqnum`, range/enum: `0..255`).
    pub seqnum: Option<u8>,
    /// Stream ID (`streamid`, range/enum: `8 bytes`).
    pub streamid: Option<Vec<u8>>,
}

impl<'a> NtscfSpec {
    /// Applies a single parsed `ntscf` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u8::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("streamid", FieldVal::Bytes(v)) => self.streamid = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
