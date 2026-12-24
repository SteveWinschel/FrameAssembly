//! 3GPP MBMS Synchronisation Protocol (SYNC) (`mbmssync`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 25.446 (MBMS Synchronisation Protocol, SYNC). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// 3GPP MBMS Synchronisation Protocol (SYNC) (`mbmssync`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MbmssyncSpec {
    /// SYNC PDU type (0=no payload, 1=with payload, 3=with header info) (`pdutype`, range/enum: `0|1|3`).
    pub pdutype: Option<u8>,
    /// Spare nibble (`spare`, range/enum: `0..15`).
    pub spare: Option<u8>,
    /// Timestamp (10ms units) (`timestamp`, range/enum: `0..65535`).
    pub timestamp: Option<u16>,
    /// Packet number (`pktnr`, range/enum: `0..65535`).
    pub pktnr: Option<u16>,
    /// Elapsed octet counter (`elapsedoct`, range/enum: `0..4294967295`).
    pub elapsedoct: Option<u32>,
    /// 6-bit header CRC (`hdrcrc`, range/enum: `0..63`).
    pub hdrcrc: Option<u8>,
    /// 10-bit payload CRC (`payloadcrc`, range/enum: `0..1023`).
    pub payloadcrc: Option<u16>,
    /// MBMS user-plane data (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> MbmssyncSpec {
    /// Applies a single parsed `mbmssync` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?);
            }
            ("spare", FieldVal::U64(v)) => {
                self.spare = Some(u8::try_from(*v).map_err(|_| "spare out of range")?);
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u16::try_from(*v).map_err(|_| "timestamp out of range")?);
            }
            ("pktnr", FieldVal::U64(v)) => {
                self.pktnr = Some(u16::try_from(*v).map_err(|_| "pktnr out of range")?);
            }
            ("elapsedoct", FieldVal::U64(v)) => {
                self.elapsedoct = Some(u32::try_from(*v).map_err(|_| "elapsedoct out of range")?);
            }
            ("hdrcrc", FieldVal::U64(v)) => {
                self.hdrcrc = Some(u8::try_from(*v).map_err(|_| "hdrcrc out of range")?);
            }
            ("payloadcrc", FieldVal::U64(v)) => {
                self.payloadcrc = Some(u16::try_from(*v).map_err(|_| "payloadcrc out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
