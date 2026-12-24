//! MEF 8 Circuit Emulation Service over Ethernet (CESoETH) (`cesoeth`) Abstract Syntax Tree definitions.
//!
//! Standard: MEF 8 Implementation Agreement. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// MEF 8 Circuit Emulation Service over Ethernet (CESoETH) (`cesoeth`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CesoethSpec {
    /// 20-bit Emulated Circuit Identifier (`ecid`, range/enum: `0..1048575`).
    pub ecid: Option<u32>,
    /// CW L (local failure) bit (`lbit`, range/enum: `bool`).
    pub lbit: Option<bool>,
    /// CW R (remote failure) bit (`rbit`, range/enum: `bool`).
    pub rbit: Option<bool>,
    /// CW M modifier bits (`mbit`, range/enum: `0..3`).
    pub mbit: Option<u8>,
    /// CW FRG fragmentation bits (`frg`, range/enum: `0..3`).
    pub frg: Option<u8>,
    /// CW length field (`cwlen`, range/enum: `0..63`).
    pub cwlen: Option<u8>,
    /// CW 16-bit sequence number (`cwseq`, range/enum: `0..65535`).
    pub cwseq: Option<u16>,
    /// 12-bit reserved field after ECID (`reserved`, range/enum: `0..4095`).
    pub reserved: Option<u16>,
    /// TDM payload bytes (`pattern`, range/enum: `hex`).
    pub pattern: Option<Vec<u8>>,
    /// TDM payload byte length (`paylen`, range/enum: `0..1480`).
    pub paylen: Option<u16>,
}

impl<'a> CesoethSpec {
    /// Applies a single parsed `cesoeth` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ecid", FieldVal::U64(v)) => {
                self.ecid = Some(u32::try_from(*v).map_err(|_| "ecid out of range")?)
            }
            ("lbit", FieldVal::Bool(v)) => self.lbit = Some(*v),
            ("lbit", FieldVal::Flag) => self.lbit = Some(true),
            ("rbit", FieldVal::Bool(v)) => self.rbit = Some(*v),
            ("rbit", FieldVal::Flag) => self.rbit = Some(true),
            ("mbit", FieldVal::U64(v)) => {
                self.mbit = Some(u8::try_from(*v).map_err(|_| "mbit out of range")?)
            }
            ("frg", FieldVal::U64(v)) => {
                self.frg = Some(u8::try_from(*v).map_err(|_| "frg out of range")?)
            }
            ("cwlen", FieldVal::U64(v)) => {
                self.cwlen = Some(u8::try_from(*v).map_err(|_| "cwlen out of range")?)
            }
            ("cwseq", FieldVal::U64(v)) => {
                self.cwseq = Some(u16::try_from(*v).map_err(|_| "cwseq out of range")?)
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u16::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("pattern", FieldVal::Bytes(v)) => self.pattern = Some(v.clone()),
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u16::try_from(*v).map_err(|_| "paylen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
