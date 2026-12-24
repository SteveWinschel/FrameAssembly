//! IEEE 1722 ACF CAN Brief (`acfcanbrief`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 1722-2016 §9.4.3. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// IEEE 1722 ACF CAN Brief (`acfcanbrief`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AcfcanbriefSpec {
    /// AVTP 64-bit Stream ID (`streamid`, range/enum: `0..18446744073709551615`).
    pub streamid: Option<u64>,
    /// NTSCF sequence number (`seqnum`, range/enum: `0..255`).
    pub seqnum: Option<u8>,
    /// ACF logical bus identifier (`busid`, range/enum: `0..31`).
    pub busid: Option<u8>,
    /// ACF 64-bit message timestamp (`msgts`, range/enum: `0..18446744073709551615`).
    pub msgts: Option<u64>,
    /// Bus message payload bytes (`busdata`, range/enum: `0..1440B`).
    pub busdata: Option<Vec<u8>>,
    /// 11-bit/29-bit CAN identifier (`canid`, range/enum: `0..536870911`).
    pub canid: Option<u32>,
    /// CAN FD format flag (`fdf`, range/enum: `bool`).
    pub fdf: Option<bool>,
    /// Extended frame format flag (`eff`, range/enum: `bool`).
    pub eff: Option<bool>,
}

impl<'a> AcfcanbriefSpec {
    /// Applies a single parsed `acfcanbrief` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("streamid", FieldVal::U64(v)) => self.streamid = Some(*v),
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u8::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("busid", FieldVal::U64(v)) => {
                self.busid = Some(u8::try_from(*v).map_err(|_| "busid out of range")?);
            }
            ("msgts", FieldVal::U64(v)) => self.msgts = Some(*v),
            ("busdata", FieldVal::Bytes(v)) => self.busdata = Some(v.clone()),
            ("canid", FieldVal::U64(v)) => {
                self.canid = Some(u32::try_from(*v).map_err(|_| "canid out of range")?);
            }
            ("fdf", FieldVal::Bool(v)) => self.fdf = Some(*v),
            ("fdf", FieldVal::Flag) => self.fdf = Some(true),
            ("eff", FieldVal::Bool(v)) => self.eff = Some(*v),
            ("eff", FieldVal::Flag) => self.eff = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
