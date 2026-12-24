//! PPP Multilink Protocol (`pppmp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1990. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Multilink Protocol (`pppmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PppmpSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// Begin(0x80)/End(0x40) fragment flags (`fragflags`, range/enum: `0..255`).
    pub fragflags: Option<u8>,
    /// 24-bit multilink sequence number (`mpseq`, range/enum: `0..16777215`).
    pub mpseq: Option<u32>,
    /// Reassembled inner PPP protocol ID (`innerpid`, range/enum: `0..65535`).
    pub innerpid: Option<u16>,
    /// Fragment payload bytes (`fragdata`, range/enum: `0..1470B`).
    pub fragdata: Option<Vec<u8>>,
}

impl<'a> PppmpSpec {
    /// Applies a single parsed `pppmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("fragflags", FieldVal::U64(v)) => {
                self.fragflags = Some(u8::try_from(*v).map_err(|_| "fragflags out of range")?);
            }
            ("mpseq", FieldVal::U64(v)) => {
                self.mpseq = Some(u32::try_from(*v).map_err(|_| "mpseq out of range")?);
            }
            ("innerpid", FieldVal::U64(v)) => {
                self.innerpid = Some(u16::try_from(*v).map_err(|_| "innerpid out of range")?);
            }
            ("fragdata", FieldVal::Bytes(v)) => self.fragdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
