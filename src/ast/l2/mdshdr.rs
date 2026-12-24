//! Cisco MDS Switch Header (MDSHDR) (`mdshdr`) Abstract Syntax Tree definitions.
//!
//! Standard: Cisco MDS 9000 Internal Switch Header (0xFCFC). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Cisco MDS Switch Header (MDSHDR) (`mdshdr`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MdshdrSpec {
    /// MDS header version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// MDS SOF bits (`sofbits`, range/enum: `0..255`).
    pub sofbits: Option<u8>,
    /// FC packet length (`pktlen`, range/enum: `0..4095`).
    pub pktlen: Option<u16>,
    /// Destination switch index (`dstidx`, range/enum: `0..1023`).
    pub dstidx: Option<u16>,
    /// Source switch index (`srcidx`, range/enum: `0..1023`).
    pub srcidx: Option<u16>,
    /// VSAN ID (`vsan`, range/enum: `0..4095`).
    pub vsan: Option<u16>,
    /// FC R_CTL byte (`rctl`, range/enum: `0..255`).
    pub rctl: Option<u8>,
    /// 24-bit FC D_ID (`did`, range/enum: `0..16777215`).
    pub did: Option<u32>,
    /// 24-bit FC S_ID (`sid`, range/enum: `0..16777215`).
    pub sid: Option<u32>,
    /// FC Type byte (`fctype`, range/enum: `0..255`).
    pub fctype: Option<u8>,
    /// FC OX_ID (`oxid`, range/enum: `0..65535`).
    pub oxid: Option<u16>,
}

impl<'a> MdshdrSpec {
    /// Applies a single parsed `mdshdr` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("sofbits", FieldVal::U64(v)) => {
                self.sofbits = Some(u8::try_from(*v).map_err(|_| "sofbits out of range")?)
            }
            ("pktlen", FieldVal::U64(v)) => {
                self.pktlen = Some(u16::try_from(*v).map_err(|_| "pktlen out of range")?)
            }
            ("dstidx", FieldVal::U64(v)) => {
                self.dstidx = Some(u16::try_from(*v).map_err(|_| "dstidx out of range")?)
            }
            ("srcidx", FieldVal::U64(v)) => {
                self.srcidx = Some(u16::try_from(*v).map_err(|_| "srcidx out of range")?)
            }
            ("vsan", FieldVal::U64(v)) => {
                self.vsan = Some(u16::try_from(*v).map_err(|_| "vsan out of range")?)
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
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
