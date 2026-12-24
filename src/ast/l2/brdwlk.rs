//! Cisco Boardwalk Fibre Channel Encapsulation (`brdwlk`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco Boardwalk Header Format (0x88AE). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Cisco Boardwalk Fibre Channel Encapsulation (`brdwlk`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BrdwlkSpec {
    /// Boardwalk version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Boardwalk flags byte (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// VSAN identifier (`vsan`, range/enum: `0..4095`).
    pub vsan: Option<u16>,
    /// FC Start-of-Frame delimiter (`sof`, range/enum: `0..255`).
    pub sof: Option<u8>,
    /// FC End-of-Frame delimiter (`eof`, range/enum: `0..255`).
    pub eof: Option<u8>,
    /// FC R_CTL byte (`rctl`, range/enum: `0..255`).
    pub rctl: Option<u8>,
    /// 24-bit FC Destination ID (`did`, range/enum: `0..16777215`).
    pub did: Option<u32>,
    /// 24-bit FC Source ID (`sid`, range/enum: `0..16777215`).
    pub sid: Option<u32>,
    /// FC Type byte (`fctype`, range/enum: `0..255`).
    pub fctype: Option<u8>,
    /// Originator Exchange ID (`oxid`, range/enum: `0..65535`).
    pub oxid: Option<u16>,
    /// Responder Exchange ID (`rxid`, range/enum: `0..65535`).
    pub rxid: Option<u16>,
}

impl<'a> BrdwlkSpec {
    /// Applies a single parsed `brdwlk` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("vsan", FieldVal::U64(v)) => {
                self.vsan = Some(u16::try_from(*v).map_err(|_| "vsan out of range")?)
            }
            ("sof", FieldVal::U64(v)) => {
                self.sof = Some(u8::try_from(*v).map_err(|_| "sof out of range")?)
            }
            ("eof", FieldVal::U64(v)) => {
                self.eof = Some(u8::try_from(*v).map_err(|_| "eof out of range")?)
            }
            ("rctl", FieldVal::U64(v)) => {
                self.rctl = Some(u8::try_from(*v).map_err(|_| "rctl out of range")?)
            }
            ("did", FieldVal::U64(v)) => {
                self.did = Some(u32::try_from(*v).map_err(|_| "did out of range")?)
            }
            ("sid", FieldVal::U64(v)) => {
                self.sid = Some(u32::try_from(*v).map_err(|_| "sid out of range")?)
            }
            ("fctype", FieldVal::U64(v)) => {
                self.fctype = Some(u8::try_from(*v).map_err(|_| "fctype out of range")?)
            }
            ("oxid", FieldVal::U64(v)) => {
                self.oxid = Some(u16::try_from(*v).map_err(|_| "oxid out of range")?)
            }
            ("rxid", FieldVal::U64(v)) => {
                self.rxid = Some(u16::try_from(*v).map_err(|_| "rxid out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
