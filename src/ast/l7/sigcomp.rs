//! Signaling Compression (RFC 3320) (`sigcomp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3320. Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Signaling Compression (RFC 3320) (`sigcomp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SigcompSpec {
    /// Set T-bit indicating returned SigComp feedback (`tbit`, range/enum: `bool`).
    pub tbit: bool,
    /// 2-bit len field (0=bytecode upload, 1=6B, 2=9B, 3=12B state ID) (`statelen`, range/enum: `0..3`).
    pub statelen: Option<u8>,
    /// 12-bit UDVM bytecode length (`codelen`, range/enum: `0..4095`).
    pub codelen: Option<u16>,
    /// 4-bit destination offset code (`dest`, range/enum: `0..15`).
    pub dest: Option<u8>,
    /// Partial state identifier bytes (`stateid`, range/enum: `6|9|12 bytes hex`).
    pub stateid: Option<Vec<u8>>,
    /// Uploaded UDVM bytecode bytes (`bytecode`, range/enum: `hex bytes`).
    pub bytecode: Option<Vec<u8>>,
    /// Returned SigComp feedback item (`feedback`, range/enum: `hex bytes`).
    pub feedback: Option<Vec<u8>>,
    /// Remaining compressed SIP/SDP payload (`compmsg`, range/enum: `hex bytes`).
    pub compmsg: Option<Vec<u8>>,
    /// Use 0xFFFF message delimiter when sent over TCP (`tcpdelim`, range/enum: `bool`).
    pub tcpdelim: bool,
    /// Use Message Format 2 (len==0, bytecode upload) (`msgtype2`, range/enum: `bool`).
    pub msgtype2: bool,
}

impl<'a> SigcompSpec {
    /// Applies a single parsed `sigcomp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tbit", FieldVal::Flag) => self.tbit = true,
            ("statelen", FieldVal::U64(v)) => {
                self.statelen = Some(u8::try_from(*v).map_err(|_| "statelen out of range")?)
            }
            ("codelen", FieldVal::U64(v)) => {
                self.codelen = Some(u16::try_from(*v).map_err(|_| "codelen out of range")?)
            }
            ("dest", FieldVal::U64(v)) => {
                self.dest = Some(u8::try_from(*v).map_err(|_| "dest out of range")?)
            }
            ("stateid", FieldVal::Bytes(v)) => self.stateid = Some(v.clone()),
            ("bytecode", FieldVal::Bytes(v)) => self.bytecode = Some(v.clone()),
            ("feedback", FieldVal::Bytes(v)) => self.feedback = Some(v.clone()),
            ("compmsg", FieldVal::Bytes(v)) => self.compmsg = Some(v.clone()),
            ("tcpdelim", FieldVal::Flag) => self.tcpdelim = true,
            ("msgtype2", FieldVal::Flag) => self.msgtype2 = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
