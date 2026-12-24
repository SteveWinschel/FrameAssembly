//! DJI UAV Drone Control Protocol (`djiuav`) Abstract Syntax Tree definitions.
//!
//! Standard: DJI Phantom / UAV TCP Control Wire Format. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// DJI UAV Drone Control Protocol (`djiuav`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DjiuavSpec {
    /// 2-byte frame magic (default 0x55BB) (`magic`, range/enum: `0..=65535`).
    pub magic: Option<u16>,
    /// PDU flags byte (`flags`, range/enum: `0..=255`).
    pub flags: Option<u8>,
    /// Little-endian 16-bit sequence number (`seqno`, range/enum: `0..=65535`).
    pub seqno: Option<u16>,
    /// Command/response PDU type (default 0x04 BCD time) (`pdutype`, range/enum: `0..=255`).
    pub pdutype: Option<u8>,
    /// PDU payload bytes (`data`, range/enum: `0..=240 bytes`).
    pub data: Option<Vec<u8>>,
    /// Corrupt trailing additive checksum byte (`badcsum`, range/enum: `true|false`).
    pub badcsum: Option<bool>,
    /// BCD time command year (`year`, range/enum: `2000..=2099`).
    pub year: Option<u16>,
    /// BCD time command month (`month`, range/enum: `1..=12`).
    pub month: Option<u8>,
    /// BCD time command day (`day`, range/enum: `1..=31`).
    pub day: Option<u8>,
    /// BCD time command hour (`hour`, range/enum: `0..=23`).
    pub hour: Option<u8>,
    /// BCD time command minute (`minute`, range/enum: `0..=59`).
    pub minute: Option<u8>,
}

impl<'a> DjiuavSpec {
    /// Applies a single parsed `djiuav` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u16::try_from(*v).map_err(|_| "magic out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            ("badcsum", FieldVal::Bool(v)) => self.badcsum = Some(*v),
            ("badcsum", FieldVal::Flag) => self.badcsum = Some(true),
            ("year", FieldVal::U64(v)) => {
                self.year = Some(u16::try_from(*v).map_err(|_| "year out of range")?)
            }
            ("month", FieldVal::U64(v)) => {
                self.month = Some(u8::try_from(*v).map_err(|_| "month out of range")?)
            }
            ("day", FieldVal::U64(v)) => {
                self.day = Some(u8::try_from(*v).map_err(|_| "day out of range")?)
            }
            ("hour", FieldVal::U64(v)) => {
                self.hour = Some(u8::try_from(*v).map_err(|_| "hour out of range")?)
            }
            ("minute", FieldVal::U64(v)) => {
                self.minute = Some(u8::try_from(*v).map_err(|_| "minute out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
