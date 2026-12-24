//! PPP Bandwidth Allocation Protocol (`bap`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2125. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Bandwidth Allocation Protocol (`bap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BapSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// BAP Code (Call-Req=1, Resp=2, Callback-Req=3, Status=7) (`code`, range/enum: `1..8`).
    pub code: Option<u8>,
    /// Identifier (`ident`, range/enum: `0..255`).
    pub ident: Option<u8>,
    /// Link-Type speed (kbps) (`linkspeed`, range/enum: `0..65535`).
    pub linkspeed: Option<u16>,
    /// Link-Type medium (ISDN=1, Async=2) (`linktype`, range/enum: `0..255`).
    pub linktype: Option<u8>,
    /// Additional BAP option TLVs (`optdata`, range/enum: `0..250B`).
    pub optdata: Option<Vec<u8>>,
}

impl<'a> BapSpec {
    /// Applies a single parsed `bap` modifier onto this specification.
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
            ("linkspeed", FieldVal::U64(v)) => {
                self.linkspeed = Some(u16::try_from(*v).map_err(|_| "linkspeed out of range")?);
            }
            ("linktype", FieldVal::U64(v)) => {
                self.linktype = Some(u8::try_from(*v).map_err(|_| "linktype out of range")?);
            }
            ("optdata", FieldVal::Bytes(v)) => self.optdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
