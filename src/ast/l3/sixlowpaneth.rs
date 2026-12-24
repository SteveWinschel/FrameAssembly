//! 6LoWPAN over Ethernet (0xA0ED) (`sixlowpaneth`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4944 / EtherType 0xA0ED. Layer: `L3` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// 6LoWPAN over Ethernet (0xA0ED) (`sixlowpaneth`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SixlowpanethSpec {
    /// 6LoWPAN dispatch byte (0x41=uncompressed IPv6) (`dispatch`, range/enum: `0..255`).
    pub dispatch: Option<u8>,
    /// 6LoWPAN encapsulated bytes (`lpdata`, range/enum: `bytes`).
    pub lpdata: Option<Vec<u8>>,
}

impl<'a> SixlowpanethSpec {
    /// Applies a single parsed `sixlowpaneth` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dispatch", FieldVal::U64(v)) => {
                self.dispatch = Some(u8::try_from(*v).map_err(|_| "dispatch out of range")?);
            }
            ("lpdata", FieldVal::Bytes(v)) => self.lpdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
