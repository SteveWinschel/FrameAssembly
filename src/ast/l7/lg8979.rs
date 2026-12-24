//! Landis & Gyr Telegyr 8979 (`lg8979`) Abstract Syntax Tree definitions.
//!
//! Standard: Landis & Gyr Telegyr 8979 SCADA RTU Protocol (over TCP). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Landis & Gyr Telegyr 8979 (`lg8979`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lg8979Spec {
    /// Frame start header byte (0xFF) (`header`, range/enum: `0..255`).
    pub header: Option<u8>,
    /// Control flags (SHR, MFC, ACK, CON, FRZ, IND, SCH, SLG) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// RTU station address (`rtuaddr`, range/enum: `0..127`).
    pub rtuaddr: Option<u8>,
    /// Last block mark bit (`lastblock`, range/enum: `flag`).
    pub lastblock: Option<bool>,
    /// Function code (`funccode`, range/enum: `0..255`).
    pub funccode: Option<u8>,
    /// Start point number (`startpt`, range/enum: `0..65535`).
    pub startpt: Option<u16>,
    /// Stop point number (`stoppt`, range/enum: `0..65535`).
    pub stoppt: Option<u16>,
}

impl<'a> Lg8979Spec {
    /// Applies a single parsed `lg8979` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("header", FieldVal::U64(v)) => {
                self.header = Some(u8::try_from(*v).map_err(|_| "header out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("rtuaddr", FieldVal::U64(v)) => {
                self.rtuaddr = Some(u8::try_from(*v).map_err(|_| "rtuaddr out of range")?);
            }
            ("lastblock", FieldVal::Bool(v)) => self.lastblock = Some(*v),
            ("lastblock", FieldVal::Flag) => self.lastblock = Some(true),
            ("funccode", FieldVal::U64(v)) => {
                self.funccode = Some(u8::try_from(*v).map_err(|_| "funccode out of range")?);
            }
            ("startpt", FieldVal::U64(v)) => {
                self.startpt = Some(u16::try_from(*v).map_err(|_| "startpt out of range")?);
            }
            ("stoppt", FieldVal::U64(v)) => {
                self.stoppt = Some(u16::try_from(*v).map_err(|_| "stoppt out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
