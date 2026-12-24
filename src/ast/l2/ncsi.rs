//! DMTF NC-SI (Network Controller Sideband Interface) (`ncsi`) Abstract Syntax Tree definitions.
//!
//! Standard: DMTF DSP0222 v1.2.0. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// DMTF NC-SI (Network Controller Sideband Interface) (`ncsi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NcsiSpec {
    /// Management Controller ID (`mcid`, range/enum: `0..255`).
    pub mcid: Option<u8>,
    /// Header Revision (0x01) (`hdrrev`, range/enum: `1..255`).
    pub hdrrev: Option<u8>,
    /// Instance ID correlating req/resp (`instanceid`, range/enum: `0..255`).
    pub instanceid: Option<u8>,
    /// Control Packet Type (0x00=ClearInitialState, 0x15=GetVersionID, 0x80+=Resp) (`cmdtype`, range/enum: `0..255`).
    pub cmdtype: Option<u8>,
    /// Package ID (bits 7..5 of Channel ID) (`pkgid`, range/enum: `0..7`).
    pub pkgid: Option<u8>,
    /// Internal Channel ID (bits 4..0) (`channelid`, range/enum: `0..31`).
    pub channelid: Option<u8>,
    /// Payload length in bytes (`paylen`, range/enum: `0..4095`).
    pub paylen: Option<u16>,
    /// Set response bit (0x80) on cmdtype (`response`, range/enum: `bool`).
    pub response: Option<bool>,
    /// Response code (0=Completed) (`respcode`, range/enum: `0..65535`).
    pub respcode: Option<u16>,
    /// Reason code (0=NoError) (`reasoncode`, range/enum: `0..65535`).
    pub reasoncode: Option<u16>,
    /// Optional 32-bit two's-complement checksum (0=unused) (`checksum`, range/enum: `0..4294967295`).
    pub checksum: Option<u32>,
    /// Shorthand for cmdtype=0x00 (`clearstate`, range/enum: `bool`).
    pub clearstate: Option<bool>,
    /// Shorthand for cmdtype=0x15 (`getver`, range/enum: `bool`).
    pub getver: Option<bool>,
    /// Shorthand for cmdtype=0x16 (`getcap`, range/enum: `bool`).
    pub getcap: Option<bool>,
}

impl<'a> NcsiSpec {
    /// Applies a single parsed `ncsi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("mcid", FieldVal::U64(v)) => {
                self.mcid = Some(u8::try_from(*v).map_err(|_| "mcid out of range")?)
            }
            ("hdrrev", FieldVal::U64(v)) => {
                self.hdrrev = Some(u8::try_from(*v).map_err(|_| "hdrrev out of range")?)
            }
            ("instanceid", FieldVal::U64(v)) => {
                self.instanceid = Some(u8::try_from(*v).map_err(|_| "instanceid out of range")?)
            }
            ("cmdtype", FieldVal::U64(v)) => {
                self.cmdtype = Some(u8::try_from(*v).map_err(|_| "cmdtype out of range")?)
            }
            ("pkgid", FieldVal::U64(v)) => {
                self.pkgid = Some(u8::try_from(*v).map_err(|_| "pkgid out of range")?)
            }
            ("channelid", FieldVal::U64(v)) => {
                self.channelid = Some(u8::try_from(*v).map_err(|_| "channelid out of range")?)
            }
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u16::try_from(*v).map_err(|_| "paylen out of range")?)
            }
            ("response", FieldVal::Bool(v)) => self.response = Some(*v),
            ("response", FieldVal::Flag) => self.response = Some(true),
            ("respcode", FieldVal::U64(v)) => {
                self.respcode = Some(u16::try_from(*v).map_err(|_| "respcode out of range")?)
            }
            ("reasoncode", FieldVal::U64(v)) => {
                self.reasoncode = Some(u16::try_from(*v).map_err(|_| "reasoncode out of range")?)
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u32::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("clearstate", FieldVal::Bool(v)) => self.clearstate = Some(*v),
            ("clearstate", FieldVal::Flag) => self.clearstate = Some(true),
            ("getver", FieldVal::Bool(v)) => self.getver = Some(*v),
            ("getver", FieldVal::Flag) => self.getver = Some(true),
            ("getcap", FieldVal::Bool(v)) => self.getcap = Some(*v),
            ("getcap", FieldVal::Flag) => self.getcap = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
