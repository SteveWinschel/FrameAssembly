//! IEEE 1722.1 AVDECC Discovery (ADP) (`avdeccadp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 1722.1-2013 §6. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// IEEE 1722.1 AVDECC Discovery (ADP) (`avdeccadp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AvdeccadpSpec {
    /// ADP message type (0=Avail, 1=Departing, 2=Discover) (`msgtype`, range/enum: `0..2`).
    pub msgtype: Option<u8>,
    /// Validity time (x2 seconds) (`validtime`, range/enum: `0..31`).
    pub validtime: Option<u8>,
    /// AVDECC Entity ID (`entityid`, range/enum: `0..18446744073709551615`).
    pub entityid: Option<u64>,
    /// Entity Model ID (`modelid`, range/enum: `0..18446744073709551615`).
    pub modelid: Option<u64>,
    /// Entity capabilities bitmask (`entitycaps`, range/enum: `0..4294967295`).
    pub entitycaps: Option<u32>,
}

impl<'a> AvdeccadpSpec {
    /// Applies a single parsed `avdeccadp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("validtime", FieldVal::U64(v)) => {
                self.validtime = Some(u8::try_from(*v).map_err(|_| "validtime out of range")?);
            }
            ("entityid", FieldVal::U64(v)) => self.entityid = Some(*v),
            ("modelid", FieldVal::U64(v)) => self.modelid = Some(*v),
            ("entitycaps", FieldVal::U64(v)) => {
                self.entitycaps = Some(u32::try_from(*v).map_err(|_| "entitycaps out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
