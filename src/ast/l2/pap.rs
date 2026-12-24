//! PPP Password Authentication Protocol (`pap`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1334 §2. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// PPP Password Authentication Protocol (`pap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PapSpec<'a> {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// PAP Code (Auth-Req=1, Ack=2, Nak=3) (`code`, range/enum: `1..3`).
    pub code: Option<u8>,
    /// PAP Identifier (`ident`, range/enum: `0..255`).
    pub ident: Option<u8>,
    /// Peer-ID username (`peerid`, range/enum: `0..255`).
    pub peerid: Option<&'a str>,
    /// Password (masked in confidential mode) (`password`, range/enum: `0..255`).
    pub password: Option<&'a str>,
    /// Ack/Nak message text (`message`, range/enum: `0..255`).
    pub message: Option<&'a str>,
}

impl<'a> PapSpec<'a> {
    /// Applies a single parsed `pap` modifier onto this specification.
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
            ("peerid", FieldVal::Str(v)) => self.peerid = Some(*v),
            ("password", FieldVal::Str(v)) => self.password = Some(*v),
            ("message", FieldVal::Str(v)) => self.message = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
