//! DTN Bundle Protocol v7 (`bpv7`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 9171 (CBOR). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DTN Bundle Protocol v7 (`bpv7`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Bpv7Spec<'a> {
    /// Source ipn node number (`srcnode`, range/enum: `1..=65535`).
    pub srcnode: Option<u64>,
    /// Source ipn service number (`srcsvc`, range/enum: `0..=65535`).
    pub srcsvc: Option<u64>,
    /// Destination ipn node number (`dstnode`, range/enum: `1..=65535`).
    pub dstnode: Option<u64>,
    /// Destination ipn service number (`dstsvc`, range/enum: `0..=65535`).
    pub dstsvc: Option<u64>,
    /// Report-to ipn node number (`reportnode`, range/enum: `1..=65535`).
    pub reportnode: Option<u64>,
    /// Report-to ipn service number (`reportsvc`, range/enum: `0..=65535`).
    pub reportsvc: Option<u64>,
    /// Primary block bundle processing control flags (`bundleflags`, range/enum: `0..=4294967295`).
    pub bundleflags: Option<u32>,
    /// DTN creation timestamp (ms since 2000-01-01) (`dtntime`, range/enum: `0..=u64::MAX`).
    pub dtntime: Option<u64>,
    /// Creation timestamp sequence number (`seqno`, range/enum: `0..=u64::MAX`).
    pub seqno: Option<u64>,
    /// Bundle lifetime in ms (compact CBOR) (`lifetime`, range/enum: `0..=u64::MAX`).
    pub lifetime: Option<u64>,
    /// CRC type for primary & payload blocks (default crc16 X.25) (`crctype`, range/enum: `none|crc16`).
    pub crctype: Option<&'a str>,
    /// Payload canonical block text (`data`, range/enum: `0..=512 UTF-8`).
    pub data: Option<&'a str>,
    /// Payload canonical block raw bytes (`hexdata`, range/enum: `0..=512 bytes`).
    pub hexdata: Option<Vec<u8>>,
}

impl<'a> Bpv7Spec<'a> {
    /// Applies a single parsed `bpv7` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("srcnode", FieldVal::U64(v)) => self.srcnode = Some(*v),
            ("srcsvc", FieldVal::U64(v)) => self.srcsvc = Some(*v),
            ("dstnode", FieldVal::U64(v)) => self.dstnode = Some(*v),
            ("dstsvc", FieldVal::U64(v)) => self.dstsvc = Some(*v),
            ("reportnode", FieldVal::U64(v)) => self.reportnode = Some(*v),
            ("reportsvc", FieldVal::U64(v)) => self.reportsvc = Some(*v),
            ("bundleflags", FieldVal::U64(v)) => {
                self.bundleflags = Some(u32::try_from(*v).map_err(|_| "bundleflags out of range")?)
            }
            ("dtntime", FieldVal::U64(v)) => self.dtntime = Some(*v),
            ("seqno", FieldVal::U64(v)) => self.seqno = Some(*v),
            ("lifetime", FieldVal::U64(v)) => self.lifetime = Some(*v),
            ("crctype", FieldVal::Str(v)) => self.crctype = Some(*v),
            ("data", FieldVal::Str(v)) => self.data = Some(*v),
            ("hexdata", FieldVal::Bytes(v)) => self.hexdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
