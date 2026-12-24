//! YAMI4 Messaging Protocol (`yami`) Abstract Syntax Tree definitions.
//!
//! Standard: YAMI4 Core Messaging Specification (inspirel.com/yami4). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// YAMI4 Messaging Protocol (`yami`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct YamiSpec {
    /// YAMI message ID (`msgid`, range/enum: `0..4294967295`).
    pub msgid: Option<u32>,
    /// Frame number within message (`framenum`, range/enum: `0..4294967295`).
    pub framenum: Option<u32>,
    /// Message header byte size (`hdrsize`, range/enum: `0..65535`).
    pub hdrsize: Option<u32>,
    /// Frame payload byte size (`paylen`, range/enum: `0..65535`).
    pub paylen: Option<u32>,
    /// Serialized YAMI parameters (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> YamiSpec {
    /// Applies a single parsed `yami` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u32::try_from(*v).map_err(|_| "msgid out of range")?);
            }
            ("framenum", FieldVal::U64(v)) => {
                self.framenum = Some(u32::try_from(*v).map_err(|_| "framenum out of range")?);
            }
            ("hdrsize", FieldVal::U64(v)) => {
                self.hdrsize = Some(u32::try_from(*v).map_err(|_| "hdrsize out of range")?);
            }
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u32::try_from(*v).map_err(|_| "paylen out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
