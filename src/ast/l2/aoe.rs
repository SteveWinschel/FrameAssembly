//! ATA over Ethernet (AoE) (`aoe`) Abstract Syntax Tree definitions.
//!
//! Standard: Coraid AoE Specification Rev 11. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// ATA over Ethernet (AoE) (`aoe`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AoeSpec {
    /// AoE protocol version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Response (R) flag (`response`, range/enum: `bool`).
    pub response: Option<bool>,
    /// Error (E) flag (`errorflag`, range/enum: `bool`).
    pub errorflag: Option<bool>,
    /// AoE error code (`errcode`, range/enum: `0..255`).
    pub errcode: Option<u8>,
    /// Shelf major address (`major`, range/enum: `0..65535`).
    pub major: Option<u16>,
    /// Slot minor address (`minor`, range/enum: `0..255`).
    pub minor: Option<u8>,
    /// AoE command (0=IssueATA, 1=QueryConfig) (`cmd`, range/enum: `0..1`).
    pub cmd: Option<u8>,
    /// 32-bit request/response tag (`tag`, range/enum: `0..4294967295`).
    pub tag: Option<u32>,
    /// Config Buffer Count (`bufcnt`, range/enum: `0..65535`).
    pub bufcnt: Option<u16>,
    /// Config Firmware Version (`firmware`, range/enum: `0..65535`).
    pub firmware: Option<u16>,
    /// Sector count (`scnt`, range/enum: `0..255`).
    pub scnt: Option<u8>,
    /// Config AoE version (`aoever`, range/enum: `0..15`).
    pub aoever: Option<u8>,
    /// Config subcommand (0=Read..4=ForceSet) (`ccmd`, range/enum: `0..4`).
    pub ccmd: Option<u8>,
    /// ATA AFlags byte (`aflags`, range/enum: `0..255`).
    pub aflags: Option<u8>,
    /// 48-bit LBA for IssueATA (`lba`, range/enum: `0..281474976710655`).
    pub lba: Option<u64>,
}

impl<'a> AoeSpec {
    /// Applies a single parsed `aoe` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("response", FieldVal::Bool(v)) => self.response = Some(*v),
            ("response", FieldVal::Flag) => self.response = Some(true),
            ("errorflag", FieldVal::Bool(v)) => self.errorflag = Some(*v),
            ("errorflag", FieldVal::Flag) => self.errorflag = Some(true),
            ("errcode", FieldVal::U64(v)) => {
                self.errcode = Some(u8::try_from(*v).map_err(|_| "errcode out of range")?)
            }
            ("major", FieldVal::U64(v)) => {
                self.major = Some(u16::try_from(*v).map_err(|_| "major out of range")?)
            }
            ("minor", FieldVal::U64(v)) => {
                self.minor = Some(u8::try_from(*v).map_err(|_| "minor out of range")?)
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?)
            }
            ("tag", FieldVal::U64(v)) => {
                self.tag = Some(u32::try_from(*v).map_err(|_| "tag out of range")?)
            }
            ("bufcnt", FieldVal::U64(v)) => {
                self.bufcnt = Some(u16::try_from(*v).map_err(|_| "bufcnt out of range")?)
            }
            ("firmware", FieldVal::U64(v)) => {
                self.firmware = Some(u16::try_from(*v).map_err(|_| "firmware out of range")?)
            }
            ("scnt", FieldVal::U64(v)) => {
                self.scnt = Some(u8::try_from(*v).map_err(|_| "scnt out of range")?)
            }
            ("aoever", FieldVal::U64(v)) => {
                self.aoever = Some(u8::try_from(*v).map_err(|_| "aoever out of range")?)
            }
            ("ccmd", FieldVal::U64(v)) => {
                self.ccmd = Some(u8::try_from(*v).map_err(|_| "ccmd out of range")?)
            }
            ("aflags", FieldVal::U64(v)) => {
                self.aflags = Some(u8::try_from(*v).map_err(|_| "aflags out of range")?)
            }
            ("lba", FieldVal::U64(v)) => self.lba = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
