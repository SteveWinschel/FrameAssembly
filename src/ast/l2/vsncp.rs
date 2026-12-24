//! PPP Vendor-Specific Network Control Protocol (`vsncp`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP2 X.S0011 / RFC 3772. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Vendor-Specific Network Control Protocol (`vsncp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VsncpSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// VSNCP Code (`code`, range/enum: `1..7`).
    pub code: Option<u8>,
    /// Identifier (`ident`, range/enum: `0..255`).
    pub ident: Option<u8>,
    /// PDN Type option (`pdntype`, range/enum: `0..255`).
    pub pdntype: Option<u8>,
    /// Additional VSNCP options (`optdata`, range/enum: `0..250B`).
    pub optdata: Option<Vec<u8>>,
}

impl<'a> VsncpSpec {
    /// Applies a single parsed `vsncp` modifier onto this specification.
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
            ("pdntype", FieldVal::U64(v)) => {
                self.pdntype = Some(u8::try_from(*v).map_err(|_| "pdntype out of range")?);
            }
            ("optdata", FieldVal::Bytes(v)) => self.optdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
