//! Intel Omni-Path Fabric Executive Header (`opafe`) Abstract Syntax Tree definitions.
//!
//! Standard: Intel Omni-Path Architecture Fabric Executive (TCP 3245-3248). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Intel Omni-Path Fabric Executive Header (`opafe`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpafeSpec {
    /// OOB header version word (`hdrver`, range/enum: `0..=4294967295`).
    pub hdrver: Option<u32>,
    /// Total message length in bytes (auto-computed if omitted) (`msglen`, range/enum: `128..=65536`).
    pub msglen: Option<u32>,
    /// OOB header magic/reserved field (`oobmagic`, range/enum: `0..=4294967295`).
    pub oobmagic: Option<u32>,
    /// Inner MAD base version (`basever`, range/enum: `0..=255`).
    pub basever: Option<u8>,
    /// Inner MAD management class (`mgmtclass`, range/enum: `0..=255`).
    pub mgmtclass: Option<u8>,
    /// Inner MAD class version (`classver`, range/enum: `0..=255`).
    pub classver: Option<u8>,
    /// Inner MAD method (`method`, range/enum: `0..=255`).
    pub method: Option<u8>,
    /// Inner MAD status (`status`, range/enum: `0..=65535`).
    pub status: Option<u16>,
    /// Inner MAD attribute ID (`attrid`, range/enum: `0..=65535`).
    pub attrid: Option<u16>,
    /// Inner MAD attribute modifier (`attrmod`, range/enum: `0..=4294967295`).
    pub attrmod: Option<u32>,
    /// Inner MAD 64-bit transaction ID (`tid`, range/enum: `0..=18446744073709551615`).
    pub tid: Option<u64>,
    /// Optional trailing MAD payload override (`madhex`, range/enum: `0..1024 bytes hex`).
    pub madhex: Option<Vec<u8>>,
}

impl<'a> OpafeSpec {
    /// Applies a single parsed `opafe` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hdrver", FieldVal::U64(v)) => {
                self.hdrver = Some(u32::try_from(*v).map_err(|_| "hdrver out of range")?)
            }
            ("msglen", FieldVal::U64(v)) => {
                self.msglen = Some(u32::try_from(*v).map_err(|_| "msglen out of range")?)
            }
            ("oobmagic", FieldVal::U64(v)) => {
                self.oobmagic = Some(u32::try_from(*v).map_err(|_| "oobmagic out of range")?)
            }
            ("basever", FieldVal::U64(v)) => {
                self.basever = Some(u8::try_from(*v).map_err(|_| "basever out of range")?)
            }
            ("mgmtclass", FieldVal::U64(v)) => {
                self.mgmtclass = Some(u8::try_from(*v).map_err(|_| "mgmtclass out of range")?)
            }
            ("classver", FieldVal::U64(v)) => {
                self.classver = Some(u8::try_from(*v).map_err(|_| "classver out of range")?)
            }
            ("method", FieldVal::U64(v)) => {
                self.method = Some(u8::try_from(*v).map_err(|_| "method out of range")?)
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?)
            }
            ("attrid", FieldVal::U64(v)) => {
                self.attrid = Some(u16::try_from(*v).map_err(|_| "attrid out of range")?)
            }
            ("attrmod", FieldVal::U64(v)) => {
                self.attrmod = Some(u32::try_from(*v).map_err(|_| "attrmod out of range")?)
            }
            ("tid", FieldVal::U64(v)) => self.tid = Some(*v),
            ("madhex", FieldVal::Bytes(v)) => self.madhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
