//! PPP AppleTalk Control Protocol (`atcp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1378. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP AppleTalk Control Protocol (`atcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AtcpSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// ATCP Code (`code`, range/enum: `1..7`).
    pub code: Option<u8>,
    /// Identifier (`ident`, range/enum: `0..255`).
    pub ident: Option<u8>,
    /// AppleTalk network number (`atnet`, range/enum: `0..65535`).
    pub atnet: Option<u16>,
    /// AppleTalk node number (`atnode`, range/enum: `0..255`).
    pub atnode: Option<u8>,
    /// Additional ATCP options (`optdata`, range/enum: `0..250B`).
    pub optdata: Option<Vec<u8>>,
}

impl<'a> AtcpSpec {
    /// Applies a single parsed `atcp` modifier onto this specification.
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
            ("atnet", FieldVal::U64(v)) => {
                self.atnet = Some(u16::try_from(*v).map_err(|_| "atnet out of range")?);
            }
            ("atnode", FieldVal::U64(v)) => {
                self.atnode = Some(u8::try_from(*v).map_err(|_| "atnode out of range")?);
            }
            ("optdata", FieldVal::Bytes(v)) => self.optdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
