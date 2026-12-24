//! Bearer Independent Call Control (`bicc`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T Q.1901. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Bearer Independent Call Control (`bicc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BiccSpec {
    /// 32-bit little-endian Call Instance Code (`cic`, range/enum: `0..4294967295`).
    pub cic: Option<u32>,
    /// Message type 0x10 (Release Complete) (`rlc`, range/enum: `bool`).
    pub rlc: bool,
    /// Message type 0x0C (Release) (`rel`, range/enum: `bool`).
    pub rel: bool,
    /// Message type 0x06 (Address Complete) (`acm`, range/enum: `bool`).
    pub acm: bool,
    /// Message type 0x09 (Answer) (`anm`, range/enum: `bool`).
    pub anm: bool,
    /// Message type 0x01 (Initial Address Message) (`iam`, range/enum: `bool`).
    pub iam: bool,
    /// Message type 0x2C (Call Progress) (`cpg`, range/enum: `bool`).
    pub cpg: bool,
    /// BICC/ISUP message type octet (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Q.850 release cause value when REL is emitted (`cause`, range/enum: `0..127`).
    pub cause: Option<u8>,
    /// Pointer to optional parameters section (`optptr`, range/enum: `0..255`).
    pub optptr: Option<u8>,
    /// Optional trailing BICC mandatory/optional parameters (`params`, range/enum: `hex bytes`).
    pub params: Option<Vec<u8>>,
}

impl<'a> BiccSpec {
    /// Applies a single parsed `bicc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cic", FieldVal::U64(v)) => {
                self.cic = Some(u32::try_from(*v).map_err(|_| "cic out of range")?)
            }
            ("rlc", FieldVal::Flag) => self.rlc = true,
            ("rel", FieldVal::Flag) => self.rel = true,
            ("acm", FieldVal::Flag) => self.acm = true,
            ("anm", FieldVal::Flag) => self.anm = true,
            ("iam", FieldVal::Flag) => self.iam = true,
            ("cpg", FieldVal::Flag) => self.cpg = true,
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("cause", FieldVal::U64(v)) => {
                self.cause = Some(u8::try_from(*v).map_err(|_| "cause out of range")?)
            }
            ("optptr", FieldVal::U64(v)) => {
                self.optptr = Some(u8::try_from(*v).map_err(|_| "optptr out of range")?)
            }
            ("params", FieldVal::Bytes(v)) => self.params = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
