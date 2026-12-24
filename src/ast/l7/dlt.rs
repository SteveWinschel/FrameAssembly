//! AUTOSAR Diagnostic Log and Trace (`dlt`) Abstract Syntax Tree definitions.
//!
//! Standard: AUTOSAR R20-11 Diagnostic Log and Trace (DLT) (UDP/TCP 3490). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// AUTOSAR Diagnostic Log and Trace (`dlt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DltSpec<'a> {
    /// Header type bitmask (WEID/WSID/WTMS/UEH/version) (`htyp`, range/enum: `0..255`).
    pub htyp: Option<u8>,
    /// Message counter (`mcnt`, range/enum: `0..255`).
    pub mcnt: Option<u8>,
    /// Total DLT message length (`length`, range/enum: `4..65535`).
    pub length: Option<u16>,
    /// 4-char ECU identifier (`ecuid`, range/enum: `0..4B`).
    pub ecuid: Option<&'a str>,
    /// Session identifier (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
    /// 0.1ms ECU timestamp (`timestamp`, range/enum: `0..4294967295`).
    pub timestamp: Option<u32>,
    /// Extended header message info (`msin`, range/enum: `0..255`).
    pub msin: Option<u8>,
    /// Number of arguments (`noar`, range/enum: `0..255`).
    pub noar: Option<u8>,
    /// 4-char Application ID (`appid`, range/enum: `4B`).
    pub appid: Option<&'a str>,
    /// 4-char Context ID (`ctxid`, range/enum: `4B`).
    pub ctxid: Option<&'a str>,
    /// Verbose/non-verbose DLT payload (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> DltSpec<'a> {
    /// Applies a single parsed `dlt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("htyp", FieldVal::U64(v)) => {
                self.htyp = Some(u8::try_from(*v).map_err(|_| "htyp out of range")?);
            }
            ("mcnt", FieldVal::U64(v)) => {
                self.mcnt = Some(u8::try_from(*v).map_err(|_| "mcnt out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("ecuid", FieldVal::Str(v)) => self.ecuid = Some(*v),
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?);
            }
            ("msin", FieldVal::U64(v)) => {
                self.msin = Some(u8::try_from(*v).map_err(|_| "msin out of range")?);
            }
            ("noar", FieldVal::U64(v)) => {
                self.noar = Some(u8::try_from(*v).map_err(|_| "noar out of range")?);
            }
            ("appid", FieldVal::Str(v)) => self.appid = Some(*v),
            ("ctxid", FieldVal::Str(v)) => self.ctxid = Some(*v),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
