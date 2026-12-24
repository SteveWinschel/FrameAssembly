//! Performance Co-Pilot Daemon (PCP pmcd) (`pmcd`) Abstract Syntax Tree definitions.
//!
//! Standard: Performance Co-Pilot (PCP) PDU Protocol. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Performance Co-Pilot Daemon (PCP pmcd) (`pmcd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PmcdSpec<'a> {
    /// PCP PDU type (0x7004 DESC_REQ) (`pdutype`, range/enum: `error|result|profile|fetch|descreq|desc|instancereq|instance|textreq|text|creds|u32`).
    pub pdutype: Option<&'a str>,
    /// Sender context/PID field (`fromid`, range/enum: `0..=4294967295`).
    pub fromid: Option<u32>,
    /// Performance Metric ID (default 0x00400001) (`pmid`, range/enum: `0..=4294967295`).
    pub pmid: Option<u32>,
    /// PCP error code for PDU_ERROR (`errorcode`, range/enum: `-2147483648..=2147483647`).
    pub errorcode: Option<i32>,
    /// Credential count for PDU_CREDS (`credcount`, range/enum: `0..=16`).
    pub credcount: Option<u32>,
    /// Credential type byte (`credtype`, range/enum: `0..=255`).
    pub credtype: Option<u8>,
    /// Credential version byte (`credver`, range/enum: `0..=255`).
    pub credver: Option<u8>,
    /// PDU_CREDS feature flags (`features`, range/enum: `0..=65535`).
    pub features: Option<u16>,
    /// Context number (`context`, range/enum: `0..=4294967295`).
    pub context: Option<u32>,
    /// Custom PDU body bytes (`data`, range/enum: `0..=1024 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> PmcdSpec<'a> {
    /// Applies a single parsed `pmcd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pdutype", FieldVal::Str(v)) => self.pdutype = Some(*v),
            ("fromid", FieldVal::U64(v)) => {
                self.fromid = Some(u32::try_from(*v).map_err(|_| "fromid out of range")?)
            }
            ("pmid", FieldVal::U64(v)) => {
                self.pmid = Some(u32::try_from(*v).map_err(|_| "pmid out of range")?)
            }
            ("errorcode", FieldVal::I64(v)) => {
                self.errorcode = Some(i32::try_from(*v).map_err(|_| "errorcode out of range")?)
            }
            ("credcount", FieldVal::U64(v)) => {
                self.credcount = Some(u32::try_from(*v).map_err(|_| "credcount out of range")?)
            }
            ("credtype", FieldVal::U64(v)) => {
                self.credtype = Some(u8::try_from(*v).map_err(|_| "credtype out of range")?)
            }
            ("credver", FieldVal::U64(v)) => {
                self.credver = Some(u8::try_from(*v).map_err(|_| "credver out of range")?)
            }
            ("features", FieldVal::U64(v)) => {
                self.features = Some(u16::try_from(*v).map_err(|_| "features out of range")?)
            }
            ("context", FieldVal::U64(v)) => {
                self.context = Some(u32::try_from(*v).map_err(|_| "context out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
