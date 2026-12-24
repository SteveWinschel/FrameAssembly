//! OMA Internal Location Protocol (`ilp`) Abstract Syntax Tree definitions.
//!
//! Standard: OMA ILP v2.0. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// OMA Internal Location Protocol (`ilp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IlpSpec {
    /// ILP major version (`major`, range/enum: `0..255`).
    pub major: Option<u8>,
    /// ILP minor version (`minor`, range/enum: `0..255`).
    pub minor: Option<u8>,
    /// ILP service indicator (`servind`, range/enum: `0..255`).
    pub servind: Option<u8>,
    /// ILP message PREQ (`preq`, range/enum: `bool`).
    pub preq: bool,
    /// ILP message PRES (`pres`, range/enum: `bool`).
    pub pres: bool,
    /// ILP message PINIT (`pinit`, range/enum: `bool`).
    pub pinit: bool,
    /// ILP message PPOS (`ppos`, range/enum: `bool`).
    pub ppos: bool,
    /// ILP message PEND (`pend`, range/enum: `bool`).
    pub pend: bool,
    /// ILP Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// Raw UPER ILP-PDU body override (`pdubytes`, range/enum: `hex bytes`).
    pub pdubytes: Option<Vec<u8>>,
}

impl<'a> IlpSpec {
    /// Applies a single parsed `ilp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("major", FieldVal::U64(v)) => {
                self.major = Some(u8::try_from(*v).map_err(|_| "major out of range")?)
            }
            ("minor", FieldVal::U64(v)) => {
                self.minor = Some(u8::try_from(*v).map_err(|_| "minor out of range")?)
            }
            ("servind", FieldVal::U64(v)) => {
                self.servind = Some(u8::try_from(*v).map_err(|_| "servind out of range")?)
            }
            ("preq", FieldVal::Flag) => self.preq = true,
            ("pres", FieldVal::Flag) => self.pres = true,
            ("pinit", FieldVal::Flag) => self.pinit = true,
            ("ppos", FieldVal::Flag) => self.ppos = true,
            ("pend", FieldVal::Flag) => self.pend = true,
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?)
            }
            ("pdubytes", FieldVal::Bytes(v)) => self.pdubytes = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
