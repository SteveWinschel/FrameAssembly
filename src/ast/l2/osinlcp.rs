//! PPP OSI Network Layer Control Protocol (`osinlcp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1377. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP OSI Network Layer Control Protocol (`osinlcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OsinlcpSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// OSINLCP Code (`code`, range/enum: `1..7`).
    pub code: Option<u8>,
    /// Identifier (`ident`, range/enum: `0..255`).
    pub ident: Option<u8>,
    /// Align-NPDU option value (`alignnpdu`, range/enum: `0..255`).
    pub alignnpdu: Option<u8>,
    /// Additional OSINLCP options (`optdata`, range/enum: `0..250B`).
    pub optdata: Option<Vec<u8>>,
}

impl<'a> OsinlcpSpec {
    /// Applies a single parsed `osinlcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u8::try_from(*v).map_err(|_| "code out of range")?);
            }
            ("ident", FieldVal::U64(v)) => {
                self.ident = Some(u8::try_from(*v).map_err(|_| "ident out of range")?);
            }
            ("alignnpdu", FieldVal::U64(v)) => {
                self.alignnpdu = Some(u8::try_from(*v).map_err(|_| "alignnpdu out of range")?);
            }
            ("optdata", FieldVal::Bytes(v)) => self.optdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
