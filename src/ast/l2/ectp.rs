//! Ethernet Configuration Testing Protocol (LOOP/ECTP) (`ectp`) Abstract Syntax Tree definitions.
//!
//! Standard: DIX Ethernet v2.0 Section 8 (CTP). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Ethernet Configuration Testing Protocol (LOOP/ECTP) (`ectp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EctpSpec {
    /// LE byte offset to next message (`skipcount`, range/enum: `0..65535`).
    pub skipcount: Option<u16>,
    /// Function code (1=Reply, 2=Forward) (`function`, range/enum: `1..2`).
    pub function: Option<u16>,
    /// Forward destination MAC (`fwdaddr`, range/enum: `MAC`).
    pub fwdaddr: Option<[u8; 6]>,
    /// Second message function code (`func2`, range/enum: `1..2`).
    pub func2: Option<u16>,
    /// Reply receipt number (`receipt`, range/enum: `0..65535`).
    pub receipt: Option<u16>,
    /// Shorthand for single Reply message (func=1) (`reply`, range/enum: `bool`).
    pub reply: Option<bool>,
    /// Shorthand for Forward+Reply (func=2) (`forward`, range/enum: `bool`).
    pub forward: Option<bool>,
    /// Optional second-hop forward MAC (`fwdaddr2`, range/enum: `MAC`).
    pub fwdaddr2: Option<[u8; 6]>,
    /// Optional loop test payload bytes (`pattern`, range/enum: `hex`).
    pub pattern: Option<Vec<u8>>,
    /// Optional test pattern length (`patlen`, range/enum: `0..1400`).
    pub patlen: Option<u16>,
}

impl<'a> EctpSpec {
    /// Applies a single parsed `ectp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("skipcount", FieldVal::U64(v)) => {
                self.skipcount = Some(u16::try_from(*v).map_err(|_| "skipcount out of range")?)
            }
            ("function", FieldVal::U64(v)) => {
                self.function = Some(u16::try_from(*v).map_err(|_| "function out of range")?)
            }
            ("fwdaddr", FieldVal::Mac(v)) => self.fwdaddr = Some(*v),
            ("func2", FieldVal::U64(v)) => {
                self.func2 = Some(u16::try_from(*v).map_err(|_| "func2 out of range")?)
            }
            ("receipt", FieldVal::U64(v)) => {
                self.receipt = Some(u16::try_from(*v).map_err(|_| "receipt out of range")?)
            }
            ("reply", FieldVal::Bool(v)) => self.reply = Some(*v),
            ("reply", FieldVal::Flag) => self.reply = Some(true),
            ("forward", FieldVal::Bool(v)) => self.forward = Some(*v),
            ("forward", FieldVal::Flag) => self.forward = Some(true),
            ("fwdaddr2", FieldVal::Mac(v)) => self.fwdaddr2 = Some(*v),
            ("pattern", FieldVal::Bytes(v)) => self.pattern = Some(v.clone()),
            ("patlen", FieldVal::U64(v)) => {
                self.patlen = Some(u16::try_from(*v).map_err(|_| "patlen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
