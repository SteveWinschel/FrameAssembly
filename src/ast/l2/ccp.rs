//! PPP Compression Control Protocol (`ccp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1962. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Compression Control Protocol (`ccp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CcpSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// CCP Code (Conf-Req=1..Reset-Ack=15) (`code`, range/enum: `1..15`).
    pub code: Option<u8>,
    /// Identifier (`ident`, range/enum: `0..255`).
    pub ident: Option<u8>,
    /// Compression algorithm (Deflate=26, MPPC=18) (`comptype`, range/enum: `0..255`).
    pub comptype: Option<u8>,
    /// Algorithm option bytes (`optdata`, range/enum: `0..250B`).
    pub optdata: Option<Vec<u8>>,
}

impl<'a> CcpSpec {
    /// Applies a single parsed `ccp` modifier onto this specification.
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
            ("comptype", FieldVal::U64(v)) => {
                self.comptype = Some(u8::try_from(*v).map_err(|_| "comptype out of range")?);
            }
            ("optdata", FieldVal::Bytes(v)) => self.optdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
