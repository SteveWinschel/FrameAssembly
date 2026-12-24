//! Xpress Transport Protocol 4.0 (XTP) (`xtp`) Abstract Syntax Tree definitions.
//!
//! Standard: XTP Forum Specification Rev 4.0 (IANA IP Proto 36). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Xpress Transport Protocol 4.0 (XTP) (`xtp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XtpSpec {
    /// 64-bit association key (`key`, range/enum: `0..2^64-1`).
    pub key: Option<u64>,
    /// Command word (ptype + options) (`cmd`, range/enum: `0..4294967295`).
    pub cmd: Option<u32>,
    /// Packet type (0=FIRST, 1=DATA, 2=CNTL, 3=JOIN, 4=DIAG) (`ptype`, range/enum: `0..15`).
    pub ptype: Option<u8>,
    /// Shorthand for FIRST packet (`first`, range/enum: `bool`).
    pub first: Option<bool>,
    /// Shorthand for DATA packet (`data`, range/enum: `bool`).
    pub data: Option<bool>,
    /// Shorthand for CNTL packet (`cntl`, range/enum: `bool`).
    pub cntl: Option<bool>,
    /// Payload segment length (`dlen`, range/enum: `0..4294967295`).
    pub dlen: Option<u32>,
    /// XTP checksum (`checksum`, range/enum: `0..4294967295`).
    pub checksum: Option<u32>,
    /// Priority/sort key (`sort`, range/enum: `0..4294967295`).
    pub sort: Option<u32>,
    /// Sync sequence number (`sync`, range/enum: `0..4294967295`).
    pub sync: Option<u32>,
    /// 64-bit sequence number (`seqno`, range/enum: `0..2^64-1`).
    pub seqno: Option<u64>,
    /// Status request bit (`sreq`, range/enum: `bool`).
    pub sreq: Option<bool>,
    /// Delayed status request bit (`dreq`, range/enum: `bool`).
    pub dreq: Option<bool>,
}

impl<'a> XtpSpec {
    /// Applies a single parsed `xtp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("key", FieldVal::U64(v)) => self.key = Some(*v),
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u32::try_from(*v).map_err(|_| "cmd out of range")?)
            }
            ("ptype", FieldVal::U64(v)) => {
                self.ptype = Some(u8::try_from(*v).map_err(|_| "ptype out of range")?)
            }
            ("first", FieldVal::Bool(v)) => self.first = Some(*v),
            ("first", FieldVal::Flag) => self.first = Some(true),
            ("data", FieldVal::Bool(v)) => self.data = Some(*v),
            ("data", FieldVal::Flag) => self.data = Some(true),
            ("cntl", FieldVal::Bool(v)) => self.cntl = Some(*v),
            ("cntl", FieldVal::Flag) => self.cntl = Some(true),
            ("dlen", FieldVal::U64(v)) => {
                self.dlen = Some(u32::try_from(*v).map_err(|_| "dlen out of range")?)
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u32::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("sort", FieldVal::U64(v)) => {
                self.sort = Some(u32::try_from(*v).map_err(|_| "sort out of range")?)
            }
            ("sync", FieldVal::U64(v)) => {
                self.sync = Some(u32::try_from(*v).map_err(|_| "sync out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => self.seqno = Some(*v),
            ("sreq", FieldVal::Bool(v)) => self.sreq = Some(*v),
            ("sreq", FieldVal::Flag) => self.sreq = Some(true),
            ("dreq", FieldVal::Bool(v)) => self.dreq = Some(*v),
            ("dreq", FieldVal::Flag) => self.dreq = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
