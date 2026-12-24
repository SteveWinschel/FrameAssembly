//! Huawei FP Multiplexing Header (`fpmux`) Abstract Syntax Tree definitions.
//!
//! Standard: Huawei Iub/FP Multiplexing Header over UDP. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Huawei FP Multiplexing Header (`fpmux`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FpmuxSpec {
    /// 15-bit user identifier (`uid`, range/enum: `0..32767`).
    pub uid: Option<u16>,
    /// Extension flag bit (`extflag`, range/enum: `bool`).
    pub extflag: Option<bool>,
    /// Multiplexed FP payload length (`length`, range/enum: `1..255`).
    pub length: Option<u8>,
    /// Multiplexed FP payload bytes (`body`, range/enum: `1..255B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> FpmuxSpec {
    /// Applies a single parsed `fpmux` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("uid", FieldVal::U64(v)) => {
                self.uid = Some(u16::try_from(*v).map_err(|_| "uid out of range")?);
            }
            ("extflag", FieldVal::Bool(v)) => self.extflag = Some(*v),
            ("extflag", FieldVal::Flag) => self.extflag = Some(true),
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u8::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
