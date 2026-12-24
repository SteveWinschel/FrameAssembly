//! ELCOM-90 Communication Protocol (`elcom`) Abstract Syntax Tree definitions.
//!
//! Standard: SINTEF ELCOM-90 (IEC 60870-6 predecessor). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// ELCOM-90 Communication Protocol (`elcom`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ElcomSpec<'a> {
    /// ELCOM message type ('0x20'=ReleaseReq, '0x30'=ReleaseRsp, '0x80'=DataReq, 'elcom.type'). (`pdutype`, range/enum: `0x00..=0xff`).
    pub pdutype: Option<u8>,
    /// Toggle response direction semantics ('elcom.response'). (`response`, range/enum: `bool`).
    pub response: Option<bool>,
    /// Release reason code ('elcom.release.reason'). (`reason`, range/enum: `0..=255`).
    pub reason: Option<u8>,
    /// Result status byte ('elcom.release.result' / 'elcom.userdata.result'). (`result`, range/enum: `0..=255`).
    pub result: Option<u8>,
    /// ELCOM user data protocol version ('elcom.userdata.version'). (`version`, range/enum: `0..=255`).
    pub version: Option<u8>,
    /// Data request group type ('elcom.datarequest.grouptype'). (`grouptype`, range/enum: `0..=255`).
    pub grouptype: Option<u8>,
    /// Data request group number ('elcom.datarequest.groupnumber'). (`groupnum`, range/enum: `0..=255`).
    pub groupnum: Option<u8>,
    /// Data request priority ('elcom.datarequest.grouppriority'). (`groupprio`, range/enum: `0..=255`).
    pub groupprio: Option<u8>,
    /// Data request group size ('elcom.datarequest.groupsize'). (`groupsize`, range/enum: `0..=255`).
    pub groupsize: Option<u8>,
    /// First group index ('elcom.datarequest.groupindex1'). (`groupidx1`, range/enum: `0..=65535`).
    pub groupidx1: Option<u16>,
    /// Second group index ('elcom.datarequest.groupindex2'). (`groupidx2`, range/enum: `0..=65535`).
    pub groupidx2: Option<u16>,
    /// Requested telemetry object identifier ('elcom.datarequest.oid'). (`oid`, range/enum: `string`).
    pub oid: Option<&'a str>,
}

impl<'a> ElcomSpec<'a> {
    /// Applies a single parsed `elcom` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?)
            }
            ("response", FieldVal::Bool(v)) => self.response = Some(*v),
            ("response", FieldVal::Flag) => self.response = Some(true),
            ("reason", FieldVal::U64(v)) => {
                self.reason = Some(u8::try_from(*v).map_err(|_| "reason out of range")?)
            }
            ("result", FieldVal::U64(v)) => {
                self.result = Some(u8::try_from(*v).map_err(|_| "result out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("grouptype", FieldVal::U64(v)) => {
                self.grouptype = Some(u8::try_from(*v).map_err(|_| "grouptype out of range")?)
            }
            ("groupnum", FieldVal::U64(v)) => {
                self.groupnum = Some(u8::try_from(*v).map_err(|_| "groupnum out of range")?)
            }
            ("groupprio", FieldVal::U64(v)) => {
                self.groupprio = Some(u8::try_from(*v).map_err(|_| "groupprio out of range")?)
            }
            ("groupsize", FieldVal::U64(v)) => {
                self.groupsize = Some(u8::try_from(*v).map_err(|_| "groupsize out of range")?)
            }
            ("groupidx1", FieldVal::U64(v)) => {
                self.groupidx1 = Some(u16::try_from(*v).map_err(|_| "groupidx1 out of range")?)
            }
            ("groupidx2", FieldVal::U64(v)) => {
                self.groupidx2 = Some(u16::try_from(*v).map_err(|_| "groupidx2 out of range")?)
            }
            ("oid", FieldVal::Str(v)) => self.oid = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
