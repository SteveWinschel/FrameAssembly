//! Licklider Transmission Protocol (LTP) (`ltp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5326 / CCSDS 734.1-B. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Licklider Transmission Protocol (LTP) (`ltp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LtpSpec<'a> {
    /// LTP version nibble (must be 0 for RFC 5326) (`version`, range/enum: `0..=15`).
    pub version: Option<u8>,
    /// 4-bit LTP segment type code (`segtype`, range/enum: `reddata|redcp|redeorp|redeob|greendata|greeneob|reports|reportack|cs|csack|u8`).
    pub segtype: Option<&'a str>,
    /// Session originator engine ID (SDNV) (`originator`, range/enum: `0..=16383`).
    pub originator: Option<u32>,
    /// Session number (SDNV) (`sessionno`, range/enum: `0..=16383`).
    pub sessionno: Option<u32>,
    /// Header extension count nibble (`hdrexts`, range/enum: `0..=15`).
    pub hdrexts: Option<u8>,
    /// Trailer extension count nibble (`trlexts`, range/enum: `0..=15`).
    pub trlexts: Option<u8>,
    /// Client service ID (1=Bundle Protocol) (`clientid`, range/enum: `0..=127`).
    pub clientid: Option<u8>,
    /// Segment data offset in bytes (SDNV) (`offset`, range/enum: `0..=16383`).
    pub offset: Option<u32>,
    /// Client service data text (`data`, range/enum: `0..=512 UTF-8`).
    pub data: Option<&'a str>,
    /// Client service raw bytes (`hexdata`, range/enum: `0..=512 bytes`).
    pub hexdata: Option<Vec<u8>>,
}

impl<'a> LtpSpec<'a> {
    /// Applies a single parsed `ltp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("segtype", FieldVal::Str(v)) => self.segtype = Some(*v),
            ("originator", FieldVal::U64(v)) => {
                self.originator = Some(u32::try_from(*v).map_err(|_| "originator out of range")?)
            }
            ("sessionno", FieldVal::U64(v)) => {
                self.sessionno = Some(u32::try_from(*v).map_err(|_| "sessionno out of range")?)
            }
            ("hdrexts", FieldVal::U64(v)) => {
                self.hdrexts = Some(u8::try_from(*v).map_err(|_| "hdrexts out of range")?)
            }
            ("trlexts", FieldVal::U64(v)) => {
                self.trlexts = Some(u8::try_from(*v).map_err(|_| "trlexts out of range")?)
            }
            ("clientid", FieldVal::U64(v)) => {
                self.clientid = Some(u8::try_from(*v).map_err(|_| "clientid out of range")?)
            }
            ("offset", FieldVal::U64(v)) => {
                self.offset = Some(u32::try_from(*v).map_err(|_| "offset out of range")?)
            }
            ("data", FieldVal::Str(v)) => self.data = Some(*v),
            ("hexdata", FieldVal::Bytes(v)) => self.hexdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
