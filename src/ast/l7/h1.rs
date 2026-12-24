//! Siemens SINEC H1 Protocol (`h1`) Abstract Syntax Tree definitions.
//!
//! Standard: Siemens SINEC H1 (Fetch/Write over ISO-on-TCP RFC 1006). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Siemens SINEC H1 Protocol (`h1`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct H1Spec {
    /// H1 header length indicator ('h1.len'; auto-computed). (`h1len`, range/enum: `8..=255`).
    pub h1len: Option<u8>,
    /// H1 opcode ('3'=WriteReq, '4'=WriteRsp, '5'=ReadReq, '6'=ReadRsp, 'h1.opcode'). (`opcode`, range/enum: `0..=255`).
    pub opcode: Option<u8>,
    /// Memory area/type ('1'=DB, '2'=MB, '3'=EB, '4'=AB, 'h1.org'). (`org`, range/enum: `0..=255`).
    pub org: Option<u8>,
    /// Memory block / DB number ('h1.dbnr'). (`dbnr`, range/enum: `0..=255`).
    pub dbnr: Option<u8>,
    /// Word offset inside memory block ('h1.dwnr'). (`dwnr`, range/enum: `0..=65535`).
    pub dwnr: Option<u16>,
    /// Transfer length in 16-bit words ('h1.dlen'). (`dlen`, range/enum: `i16`).
    pub dlen: Option<i16>,
    /// Response status byte ('h1.resvalue'). (`resvalue`, range/enum: `0..=255`).
    pub resvalue: Option<u8>,
    /// COTP TPDU number ('cotp.tpdu-number'). (`tpduref`, range/enum: `0..=127`).
    pub tpduref: Option<u8>,
    /// COTP Last Data Unit flag ('cotp.eot'). (`eot`, range/enum: `bool`).
    pub eot: Option<bool>,
    /// Parameter block type ('3'=Request, '0x0F'=Response, 'h1.block_type'). (`reqblocktype`, range/enum: `0..=255`).
    pub reqblocktype: Option<u8>,
    /// Optional Fetch/Write PLC memory payload bytes. (`h1data`, range/enum: `bytes`).
    pub h1data: Option<Vec<u8>>,
}

impl<'a> H1Spec {
    /// Applies a single parsed `h1` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("h1len", FieldVal::U64(v)) => {
                self.h1len = Some(u8::try_from(*v).map_err(|_| "h1len out of range")?)
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("org", FieldVal::U64(v)) => {
                self.org = Some(u8::try_from(*v).map_err(|_| "org out of range")?)
            }
            ("dbnr", FieldVal::U64(v)) => {
                self.dbnr = Some(u8::try_from(*v).map_err(|_| "dbnr out of range")?)
            }
            ("dwnr", FieldVal::U64(v)) => {
                self.dwnr = Some(u16::try_from(*v).map_err(|_| "dwnr out of range")?)
            }
            ("dlen", FieldVal::I64(v)) => {
                self.dlen = Some(i16::try_from(*v).map_err(|_| "dlen out of range")?)
            }
            ("resvalue", FieldVal::U64(v)) => {
                self.resvalue = Some(u8::try_from(*v).map_err(|_| "resvalue out of range")?)
            }
            ("tpduref", FieldVal::U64(v)) => {
                self.tpduref = Some(u8::try_from(*v).map_err(|_| "tpduref out of range")?)
            }
            ("eot", FieldVal::Bool(v)) => self.eot = Some(*v),
            ("eot", FieldVal::Flag) => self.eot = Some(true),
            ("reqblocktype", FieldVal::U64(v)) => {
                self.reqblocktype = Some(u8::try_from(*v).map_err(|_| "reqblocktype out of range")?)
            }
            ("h1data", FieldVal::Bytes(v)) => self.h1data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
