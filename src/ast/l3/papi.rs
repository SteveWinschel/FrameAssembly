//! Aruba Process Application Programming Interface (PAPI) (`papi`) Abstract Syntax Tree definitions.
//!
//! Standard: Aruba PAPI (UDP 8211). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Aruba Process Application Programming Interface (PAPI) (`papi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PapiSpec {
    /// PAPI header magic (0x4972) (`magic`, range/enum: `0..65535`).
    pub magic: Option<u16>,
    /// PAPI version (`version`, range/enum: `0..65535`).
    pub version: Option<u16>,
    /// Packet sequence number (`seqno`, range/enum: `0..4294967295`).
    pub seqno: Option<u32>,
    /// Sender IPv4 in header (`srcipval`, range/enum: `IPv4`).
    pub srcipval: Option<IpAddr>,
    /// Target IPv4 in header (`dstipval`, range/enum: `IPv4`).
    pub dstipval: Option<IpAddr>,
    /// Logical PAPI source port (`srcportval`, range/enum: `0..65535`).
    pub srcportval: Option<u16>,
    /// Logical PAPI destination port (`dstportval`, range/enum: `0..65535`).
    pub dstportval: Option<u16>,
    /// Header flags (`flags`, range/enum: `0..65535`).
    pub flags: Option<u16>,
    /// Body length (`paylen`, range/enum: `0..65535`).
    pub paylen: Option<u16>,
    /// Optional body bytes (`body`, range/enum: `hex`).
    pub body: Option<Vec<u8>>,
}

impl<'a> PapiSpec {
    /// Applies a single parsed `papi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u16::try_from(*v).map_err(|_| "magic out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u32::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("srcipval", FieldVal::Ip(v)) => self.srcipval = Some(*v),
            ("dstipval", FieldVal::Ip(v)) => self.dstipval = Some(*v),
            ("srcportval", FieldVal::U64(v)) => {
                self.srcportval = Some(u16::try_from(*v).map_err(|_| "srcportval out of range")?)
            }
            ("dstportval", FieldVal::U64(v)) => {
                self.dstportval = Some(u16::try_from(*v).map_err(|_| "dstportval out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u16::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("paylen", FieldVal::U64(v)) => {
                self.paylen = Some(u16::try_from(*v).map_err(|_| "paylen out of range")?)
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
