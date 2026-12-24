//! PPP Multiplexing Control Protocol (`pppmuxcp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3153. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PPP Multiplexing Control Protocol (`pppmuxcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PppmuxcpSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// PPPMuxCP Code (`code`, range/enum: `1..7`).
    pub code: Option<u8>,
    /// Identifier (`ident`, range/enum: `0..255`).
    pub ident: Option<u8>,
    /// Default PID option (`defaultpid`, range/enum: `0..65535`).
    pub defaultpid: Option<u16>,
    /// Additional PPPMuxCP options (`optdata`, range/enum: `0..250B`).
    pub optdata: Option<Vec<u8>>,
}

impl<'a> PppmuxcpSpec {
    /// Applies a single parsed `pppmuxcp` modifier onto this specification.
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
            ("defaultpid", FieldVal::U64(v)) => {
                self.defaultpid = Some(u16::try_from(*v).map_err(|_| "defaultpid out of range")?);
            }
            ("optdata", FieldVal::Bytes(v)) => self.optdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
