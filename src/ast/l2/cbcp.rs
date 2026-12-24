//! PPP Callback Control Protocol (`cbcp`) Abstract Syntax Tree definitions.
//!
//! Standard: Microsoft CBCP (draft-ietf-pppext-callback-cp-02). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Callback Control Protocol (`cbcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CbcpSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// Control protocol message code (Configure-Request=1, Ack=2, Nak=3, Reject=4) (`code`, range/enum: `0..255`).
    pub code: Option<u8>,
    /// Identifier matching requests and replies (`ident`, range/enum: `0..255`).
    pub ident: Option<u8>,
    /// Control packet length including 4-byte header (`cplen`, range/enum: `4..1480`).
    pub cplen: Option<u16>,
    /// Primary option type TLV code (`opttype`, range/enum: `0..255`).
    pub opttype: Option<u8>,
    /// Raw option TLV bytes (`optdata`, range/enum: `0..250B`).
    pub optdata: Option<Vec<u8>>,
}

impl<'a> CbcpSpec {
    /// Applies a single parsed `cbcp` modifier onto this specification.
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
            ("cplen", FieldVal::U64(v)) => {
                self.cplen = Some(u16::try_from(*v).map_err(|_| "cplen out of range")?);
            }
            ("opttype", FieldVal::U64(v)) => {
                self.opttype = Some(u8::try_from(*v).map_err(|_| "opttype out of range")?);
            }
            ("optdata", FieldVal::Bytes(v)) => self.optdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
