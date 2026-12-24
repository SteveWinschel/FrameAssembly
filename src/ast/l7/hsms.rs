//! SEMI E37 HSMS (`hsms`) Abstract Syntax Tree definitions.
//!
//! Standard: SEMI E37 (High-Speed SECS Message Services, TCP 5000). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// SEMI E37 HSMS (`hsms`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HsmsSpec {
    /// HSMS Session ID / Device ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// W-bit (reply expected) (`wbit`, range/enum: `flag`).
    pub wbit: Option<bool>,
    /// SECS-II Stream number (S) (`streamnum`, range/enum: `0..127`).
    pub streamnum: Option<u8>,
    /// SECS-II Function number (F) (`function`, range/enum: `0..255`).
    pub function: Option<u8>,
    /// Presentation Type (0=SECS-II Encoding) (`ptype`, range/enum: `0..255`).
    pub ptype: Option<u8>,
    /// Session Type (0=Data, 1=Select.req, 2=Select.rsp, 5=Linktest.req, 6=Linktest.rsp, 9=Separate.req) (`stype`, range/enum: `0..9`).
    pub stype: Option<u8>,
    /// 4-byte transaction correlation System Bytes (`systembytes`, range/enum: `0..4294967295`).
    pub systembytes: Option<u32>,
    /// Optional SECS-II encoded data item bytes (`secsdata`, range/enum: `0..4095 bytes`).
    pub secsdata: Option<Vec<u8>>,
}

impl<'a> HsmsSpec {
    /// Applies a single parsed `hsms` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("wbit", FieldVal::Bool(v)) => self.wbit = Some(*v),
            ("wbit", FieldVal::Flag) => self.wbit = Some(true),
            ("streamnum", FieldVal::U64(v)) => {
                self.streamnum = Some(u8::try_from(*v).map_err(|_| "streamnum out of range")?);
            }
            ("function", FieldVal::U64(v)) => {
                self.function = Some(u8::try_from(*v).map_err(|_| "function out of range")?);
            }
            ("ptype", FieldVal::U64(v)) => {
                self.ptype = Some(u8::try_from(*v).map_err(|_| "ptype out of range")?);
            }
            ("stype", FieldVal::U64(v)) => {
                self.stype = Some(u8::try_from(*v).map_err(|_| "stype out of range")?);
            }
            ("systembytes", FieldVal::U64(v)) => {
                self.systembytes = Some(u32::try_from(*v).map_err(|_| "systembytes out of range")?);
            }
            ("secsdata", FieldVal::Bytes(v)) => self.secsdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
