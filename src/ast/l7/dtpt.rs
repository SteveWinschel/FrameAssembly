//! Microsoft DeskTop PassThrough Protocol (`dtpt`) Abstract Syntax Tree definitions.
//!
//! Standard: Microsoft ActiveSync DTPT Protocol (TCP 5721). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Microsoft DeskTop PassThrough Protocol (`dtpt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DtptSpec {
    /// DTPT protocol version (`version`, range/enum: `1..1`).
    pub version: Option<u8>,
    /// DTPT message type (9=ConnectRequest) (`msgtype`, range/enum: `1..20`).
    pub msgtype: Option<u8>,
    /// Message flags (`flags`, range/enum: `0..65535`).
    pub flags: Option<u16>,
    /// Session identifier (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
    /// DTPT connect/data payload (`data`, range/enum: `0..1400B`).
    pub data: Option<Vec<u8>>,
}

impl<'a> DtptSpec {
    /// Applies a single parsed `dtpt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u16::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
