//! Broadcom Switch Tag Protocol (BRCM-Tag) (`brcmtag`) Abstract Syntax Tree definitions.
//!
//! Standard: Linux net/dsa/tag_brcm.c / Broadcom StrataXGS/Robo. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;

/// Broadcom Switch Tag Protocol (BRCM-Tag) (`brcmtag`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BrcmtagSpec {
    /// 3-bit BRCM tag opcode (0=Normal, 1=MACMgmt, ...) (`opcode`, range/enum: `0..7`).
    pub opcode: Option<u8>,
    /// Traffic class (ingress/egress) (`tcval`, range/enum: `0..7`).
    pub tcval: Option<u8>,
    /// Tag enforcement field (`te`, range/enum: `0..3`).
    pub te: Option<u8>,
    /// Timestamp flag (`ts`, range/enum: `bool`).
    pub ts: Option<bool>,
    /// Destination port bitmap/ID (`dstportmap`, range/enum: `0..65535`).
    pub dstportmap: Option<u16>,
    /// Source switch port number (`srcportid`, range/enum: `0..31`).
    pub srcportid: Option<u8>,
    /// CPU trap reason code (`reason`, range/enum: `0..255`).
    pub reason: Option<u8>,
    /// Mirror copy flag (`mirror`, range/enum: `bool`).
    pub mirror: Option<bool>,
    /// Payload fill byte (`padbyte`, range/enum: `0..255`).
    pub padbyte: Option<u8>,
    /// Payload length (`paylen`, range/enum: `0..1496`).
    pub paylen: Option<u16>,
}

impl<'a> BrcmtagSpec {
    /// Applies a single parsed `brcmtag` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("tcval", FieldVal::U64(v)) => {
                self.tcval = Some(u8::try_from(*v).map_err(|_| "tcval out of range")?)
            }
            ("te", FieldVal::U64(v)) => {
                self.te = Some(u8::try_from(*v).map_err(|_| "te out of range")?)
            }
            ("ts", FieldVal::Bool(v)) => self.ts = Some(*v),
            ("ts", FieldVal::Flag) => self.ts = Some(true),
            ("dstportmap", FieldVal::U64(v)) => {
                self.dstportmap = Some(u16::try_from(*v).map_err(|_| "dstportmap out of range")?)
            }
            ("srcportid", FieldVal::U64(v)) => {
                self.srcportid = Some(u8::try_from(*v).map_err(|_| "srcportid out of range")?)
            }
            ("reason", FieldVal::U64(v)) => {
                self.reason = Some(u8::try_from(*v).map_err(|_| "reason out of range")?)
            }
            ("mirror", FieldVal::Bool(v)) => self.mirror = Some(*v),
            ("mirror", FieldVal::Flag) => self.mirror = Some(true),
            ("padbyte", FieldVal::U64(v)) => {
                self.padbyte = Some(u8::try_from(*v).map_err(|_| "padbyte out of range")?)
            }
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u16::try_from(*v).map_err(|_| "paylen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
