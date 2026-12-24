//! Pegasus Lightweight Stream Control (`lsc`) Abstract Syntax Tree definitions.
//!
//! Standard: Time Warner / Pegasus Lightweight Stream Control (LSC, CableLabs). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Pegasus Lightweight Stream Control (`lsc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LscSpec {
    /// LSC protocol version (`version`, range/enum: `1..2`).
    pub version: Option<u8>,
    /// Transaction identifier (`transid`, range/enum: `0..255`).
    pub transid: Option<u8>,
    /// Operation code (1=PAUSE, 2=RESUME, 3=STATUS, 4=RESET, 5=JUMP, 6=PLAY) (`opcode`, range/enum: `0..255`).
    pub opcode: Option<u8>,
    /// Status code (`statuscode`, range/enum: `0..255`).
    pub statuscode: Option<u8>,
    /// VoD stream handle (`streamhandle`, range/enum: `0..4294967295`).
    pub streamhandle: Option<u32>,
    /// Start Normal Play Time (ms) (`startnpt`, range/enum: `-2147483648..2147483647`).
    pub startnpt: Option<i32>,
    /// Stop Normal Play Time (ms) (`stopnpt`, range/enum: `-2147483648..2147483647`).
    pub stopnpt: Option<i32>,
    /// Current NPT (ms) (`currentnpt`, range/enum: `-2147483648..2147483647`).
    pub currentnpt: Option<i32>,
    /// Playback scale numerator (`scalenum`, range/enum: `-32768..32767`).
    pub scalenum: Option<i16>,
    /// Playback scale denominator (`scaledenum`, range/enum: `1..65535`).
    pub scaledenum: Option<u16>,
    /// Server playback mode (`mode`, range/enum: `0..255`).
    pub mode: Option<u8>,
}

impl<'a> LscSpec {
    /// Applies a single parsed `lsc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("transid", FieldVal::U64(v)) => {
                self.transid = Some(u8::try_from(*v).map_err(|_| "transid out of range")?);
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("statuscode", FieldVal::U64(v)) => {
                self.statuscode = Some(u8::try_from(*v).map_err(|_| "statuscode out of range")?);
            }
            ("streamhandle", FieldVal::U64(v)) => {
                self.streamhandle =
                    Some(u32::try_from(*v).map_err(|_| "streamhandle out of range")?);
            }
            ("startnpt", FieldVal::I64(v)) => {
                self.startnpt = Some(i32::try_from(*v).map_err(|_| "startnpt out of range")?);
            }
            ("stopnpt", FieldVal::I64(v)) => {
                self.stopnpt = Some(i32::try_from(*v).map_err(|_| "stopnpt out of range")?);
            }
            ("currentnpt", FieldVal::I64(v)) => {
                self.currentnpt = Some(i32::try_from(*v).map_err(|_| "currentnpt out of range")?);
            }
            ("scalenum", FieldVal::I64(v)) => {
                self.scalenum = Some(i16::try_from(*v).map_err(|_| "scalenum out of range")?);
            }
            ("scaledenum", FieldVal::U64(v)) => {
                self.scaledenum = Some(u16::try_from(*v).map_err(|_| "scaledenum out of range")?);
            }
            ("mode", FieldVal::U64(v)) => {
                self.mode = Some(u8::try_from(*v).map_err(|_| "mode out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
