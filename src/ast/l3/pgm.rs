//! Pragmatic General Multicast (PGM) (`pgm`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3208. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Pragmatic General Multicast (PGM) (`pgm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PgmSpec {
    /// PGM source port (`sport`, range/enum: `0..65535`).
    pub sport: Option<u16>,
    /// PGM destination port (`dport`, range/enum: `0..65535`).
    pub dport: Option<u16>,
    /// PGM type (0=SPM, 4=ODATA, 5=RDATA, 8=NAK, 10=NCF) (`msgtype`, range/enum: `0..15`).
    pub msgtype: Option<u8>,
    /// Shorthand for SPM (0x00) (`spm`, range/enum: `bool`).
    pub spm: Option<bool>,
    /// Shorthand for ODATA (0x04) (`odata`, range/enum: `bool`).
    pub odata: Option<bool>,
    /// Shorthand for RDATA (0x05) (`rdata`, range/enum: `bool`).
    pub rdata: Option<bool>,
    /// Shorthand for NAK (0x08) (`nak`, range/enum: `bool`).
    pub nak: Option<bool>,
    /// Shorthand for NCF (0x0A) (`ncf`, range/enum: `bool`).
    pub ncf: Option<bool>,
    /// Option extension flags (`optflags`, range/enum: `0..255`).
    pub optflags: Option<u8>,
    /// RFC 3208 ones-complement checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// 48-bit Global Source Identifier (`gsi`, range/enum: `6 bytes`).
    pub gsi: Option<Vec<u8>>,
    /// TSDU length (`tsdu`, range/enum: `0..65535`).
    pub tsdu: Option<u16>,
    /// SPM/ODATA sequence number (`seqno`, range/enum: `0..4294967295`).
    pub seqno: Option<u32>,
    /// Trailing edge sequence number (`trail`, range/enum: `0..4294967295`).
    pub trail: Option<u32>,
    /// Leading edge sequence number (`lead`, range/enum: `0..4294967295`).
    pub lead: Option<u32>,
}

impl<'a> PgmSpec {
    /// Applies a single parsed `pgm` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sport", FieldVal::U64(v)) => {
                self.sport = Some(u16::try_from(*v).map_err(|_| "sport out of range")?)
            }
            ("dport", FieldVal::U64(v)) => {
                self.dport = Some(u16::try_from(*v).map_err(|_| "dport out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("spm", FieldVal::Bool(v)) => self.spm = Some(*v),
            ("spm", FieldVal::Flag) => self.spm = Some(true),
            ("odata", FieldVal::Bool(v)) => self.odata = Some(*v),
            ("odata", FieldVal::Flag) => self.odata = Some(true),
            ("rdata", FieldVal::Bool(v)) => self.rdata = Some(*v),
            ("rdata", FieldVal::Flag) => self.rdata = Some(true),
            ("nak", FieldVal::Bool(v)) => self.nak = Some(*v),
            ("nak", FieldVal::Flag) => self.nak = Some(true),
            ("ncf", FieldVal::Bool(v)) => self.ncf = Some(*v),
            ("ncf", FieldVal::Flag) => self.ncf = Some(true),
            ("optflags", FieldVal::U64(v)) => {
                self.optflags = Some(u8::try_from(*v).map_err(|_| "optflags out of range")?)
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("gsi", FieldVal::Bytes(v)) => self.gsi = Some(v.clone()),
            ("tsdu", FieldVal::U64(v)) => {
                self.tsdu = Some(u16::try_from(*v).map_err(|_| "tsdu out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("trail", FieldVal::U64(v)) => {
                self.trail = Some(u32::try_from(*v).map_err(|_| "trail out of range")?)
            }
            ("lead", FieldVal::U64(v)) => {
                self.lead = Some(u32::try_from(*v).map_err(|_| "lead out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
