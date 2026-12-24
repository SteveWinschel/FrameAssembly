//! Cross Net Debugger (XNET) (`xnet`) Abstract Syntax Tree definitions.
//!
//! Standard: IEN 158 (IANA 15). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Cross Net Debugger (XNET) (`xnet`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XnetSpec {
    /// XNET debugger opcode (`opcode`, range/enum: `0..255`).
    pub opcode: Option<u8>,
    /// Control flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Debug session identifier (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// Sequence number (`seqnum`, range/enum: `0..65535`).
    pub seqnum: Option<u16>,
}

impl<'a> XnetSpec {
    /// Applies a single parsed `xnet` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u16::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
