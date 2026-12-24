//! PPP Multiplexing (`pppmux`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3153. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Multiplexing (`pppmux`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PppmuxSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// Protocol Field Flag (`pff`, range/enum: `bool`).
    pub pff: Option<bool>,
    /// Length Extension bit (`lxt`, range/enum: `bool`).
    pub lxt: Option<bool>,
    /// Sub-frame PPP Protocol ID (`subpid`, range/enum: `0..65535`).
    pub subpid: Option<u16>,
    /// Sub-frame payload (`subdata`, range/enum: `1..1470B`).
    pub subdata: Option<Vec<u8>>,
}

impl<'a> PppmuxSpec {
    /// Applies a single parsed `pppmux` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("pff", FieldVal::Bool(v)) => self.pff = Some(*v),
            ("pff", FieldVal::Flag) => self.pff = Some(true),
            ("lxt", FieldVal::Bool(v)) => self.lxt = Some(*v),
            ("lxt", FieldVal::Flag) => self.lxt = Some(true),
            ("subpid", FieldVal::U64(v)) => {
                self.subpid = Some(u16::try_from(*v).map_err(|_| "subpid out of range")?);
            }
            ("subdata", FieldVal::Bytes(v)) => self.subdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
