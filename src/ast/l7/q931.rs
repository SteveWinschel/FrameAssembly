//! ITU-T Q.931 over SCTP (`q931`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T Q.931 / IANA SCTP PPID 13. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ITU-T Q.931 over SCTP (`q931`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Q931Spec {
    /// Protocol Discriminator (0x08=Q.931) (`pd`, range/enum: `0..255`).
    pub pd: Option<u8>,
    /// Call Reference Value (`callref`, range/enum: `0..32767`).
    pub callref: Option<u16>,
    /// Call Reference Flag (0=originating, 1=destination) (`crflag`, range/enum: `bool`).
    pub crflag: bool,
    /// Message type 0x4D (RELEASE) (`release`, range/enum: `bool`).
    pub release: bool,
    /// Message type 0x05 (SETUP) (`setup`, range/enum: `bool`).
    pub setup: bool,
    /// Message type 0x02 (CALL PROCEEDING) (`callproc`, range/enum: `bool`).
    pub callproc: bool,
    /// Message type 0x01 (ALERTING) (`alerting`, range/enum: `bool`).
    pub alerting: bool,
    /// Message type 0x07 (CONNECT) (`connect`, range/enum: `bool`).
    pub connect: bool,
    /// Message type 0x45 (DISCONNECT) (`disconnect`, range/enum: `bool`).
    pub disconnect: bool,
    /// Message type 0x5A (RELEASE COMPLETE) (`relcomp`, range/enum: `bool`).
    pub relcomp: bool,
    /// Q.931 message type octet (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Optional Cause IE (0x08) Q.850 code (`cause`, range/enum: `0..127`).
    pub cause: Option<u8>,
    /// Optional trailing Q.931 Information Elements (`ies`, range/enum: `hex bytes`).
    pub ies: Option<Vec<u8>>,
}

impl<'a> Q931Spec {
    /// Applies a single parsed `q931` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pd", FieldVal::U64(v)) => {
                self.pd = Some(u8::try_from(*v).map_err(|_| "pd out of range")?)
            }
            ("callref", FieldVal::U64(v)) => {
                self.callref = Some(u16::try_from(*v).map_err(|_| "callref out of range")?)
            }
            ("crflag", FieldVal::Flag) => self.crflag = true,
            ("release", FieldVal::Flag) => self.release = true,
            ("setup", FieldVal::Flag) => self.setup = true,
            ("callproc", FieldVal::Flag) => self.callproc = true,
            ("alerting", FieldVal::Flag) => self.alerting = true,
            ("connect", FieldVal::Flag) => self.connect = true,
            ("disconnect", FieldVal::Flag) => self.disconnect = true,
            ("relcomp", FieldVal::Flag) => self.relcomp = true,
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("cause", FieldVal::U64(v)) => {
                self.cause = Some(u8::try_from(*v).map_err(|_| "cause out of range")?)
            }
            ("ies", FieldVal::Bytes(v)) => self.ies = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
