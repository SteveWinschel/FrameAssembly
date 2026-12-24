//! GE Fanuc Ethernet Global Data (`egd`) Abstract Syntax Tree definitions.
//!
//! Standard: GE Fanuc / Emerson EGD Specification (UDP 18246). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// GE Fanuc Ethernet Global Data (`egd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EgdSpec {
    /// EGD PDU type ('13'=Data Production, 'egd.type'). (`pdutype`, range/enum: `0..=255`).
    pub pdutype: Option<u8>,
    /// EGD protocol version ('egd.ver'). (`version`, range/enum: `1..=255`).
    pub version: Option<u8>,
    /// Producer sample sequence/request ID ('egd.rid'). (`requestid`, range/enum: `0..=65535`).
    pub requestid: Option<u16>,
    /// Producer identifier IPv4 address ('egd.pid'). (`producerid`, range/enum: `IPv4`).
    pub producerid: Option<IpAddr>,
    /// Exchange identifier ('egd.exid'). (`exchangeid`, range/enum: `0..=0xffffffff`).
    pub exchangeid: Option<u32>,
    /// Unix epoch seconds of sample ('egd.time'). (`sec`, range/enum: `0..=0xffffffff`).
    pub sec: Option<u32>,
    /// Nanoseconds fraction of sample ('egd.time'). (`nsec`, range/enum: `0..=999999999`).
    pub nsec: Option<u32>,
    /// Production status word ('1'=No error, 'egd.stat'). (`status`, range/enum: `0..=0xffffffff`).
    pub status: Option<u32>,
    /// Configuration CRC/signature ('egd.csig'). (`configsig`, range/enum: `0..=0xffffffff`).
    pub configsig: Option<u32>,
    /// Reserved header word ('egd.rsrv'). (`reserved`, range/enum: `0..=0xffffffff`).
    pub reserved: Option<u32>,
    /// Exchange register/discrete payload bytes ('data.data'). (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> EgdSpec {
    /// Applies a single parsed `egd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("requestid", FieldVal::U64(v)) => {
                self.requestid = Some(u16::try_from(*v).map_err(|_| "requestid out of range")?)
            }
            ("producerid", FieldVal::Ip(v)) => self.producerid = Some(*v),
            ("exchangeid", FieldVal::U64(v)) => {
                self.exchangeid = Some(u32::try_from(*v).map_err(|_| "exchangeid out of range")?)
            }
            ("sec", FieldVal::U64(v)) => {
                self.sec = Some(u32::try_from(*v).map_err(|_| "sec out of range")?)
            }
            ("nsec", FieldVal::U64(v)) => {
                self.nsec = Some(u32::try_from(*v).map_err(|_| "nsec out of range")?)
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u32::try_from(*v).map_err(|_| "status out of range")?)
            }
            ("configsig", FieldVal::U64(v)) => {
                self.configsig = Some(u32::try_from(*v).map_err(|_| "configsig out of range")?)
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u32::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
