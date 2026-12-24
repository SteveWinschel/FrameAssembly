//! PPP Challenge Handshake Authentication Protocol (`chap`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1994. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Challenge Handshake Authentication Protocol (`chap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChapSpec<'a> {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// CHAP Code (Challenge=1, Response=2, Success=3, Failure=4) (`code`, range/enum: `1..4`).
    pub code: Option<u8>,
    /// CHAP Identifier (`ident`, range/enum: `0..255`).
    pub ident: Option<u8>,
    /// Challenge/Response digest value (`value`, range/enum: `1..255B`).
    pub value: Option<Vec<u8>>,
    /// Peer name string (`peername`, range/enum: `0..255`).
    pub peername: Option<&'a str>,
    /// Success/Failure message text (`message`, range/enum: `0..255`).
    pub message: Option<&'a str>,
}

impl<'a> ChapSpec<'a> {
    /// Applies a single parsed `chap` modifier onto this specification.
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
            ("value", FieldVal::Bytes(v)) => self.value = Some(v.clone()),
            ("peername", FieldVal::Str(v)) => self.peername = Some(*v),
            ("message", FieldVal::Str(v)) => self.message = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
