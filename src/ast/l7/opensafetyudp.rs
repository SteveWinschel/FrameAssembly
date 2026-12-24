//! openSAFETY over UDP (`opensafetyudp`) Abstract Syntax Tree definitions.
//!
//! Standard: IEC 61784-3 / EPSG DS 309 (openSAFETY over UDP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// openSAFETY over UDP (`opensafetyudp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpensafetyudpSpec {
    /// UDP transport header version ('opensafety.udp_transport.version'). (`version`, range/enum: `0..=255`).
    pub version: Option<u8>,
    /// Data type flag ('1'=Cyclic, '0'=ACyclic, 'opensafety.udp_transport.flags.type'). (`cyclic`, range/enum: `bool`).
    pub cyclic: Option<bool>,
    /// Transport rolling packet counter ('opensafety.udp_transport.counter'). (`counter`, range/enum: `0..=65535`).
    pub counter: Option<u16>,
    /// Transport sender ID ('opensafety.udp_transport.sender'). (`sender`, range/enum: `0..=0xffffffff`).
    pub sender: Option<u32>,
    /// Target safety datapoint ID ('opensafety.udp_transport.datapoint'). (`datapoint`, range/enum: `0..=65535`).
    pub datapoint: Option<u16>,
    /// Inner openSAFETY Safety Node address ('opensafety.msg.node'). (`saddr`, range/enum: `1..=1023`).
    pub saddr: Option<u16>,
    /// Inner openSAFETY Safety Domain/SDN ('opensafety.msg.network'). (`domain`, range/enum: `1..=1023`).
    pub domain: Option<u16>,
    /// Inner openSAFETY frame ID ('0x30'=SPDO, '0x28'=SNMT, '0x38'=SSDO). (`msgtype`, range/enum: `0..=63`).
    pub msgtype: Option<u8>,
    /// Inner openSAFETY consecutive time counter ('CT'). (`ct`, range/enum: `0..=65535`).
    pub ct: Option<u16>,
    /// SCM UDID for inner dual-subframe CRC ('opensafety.scm_udid'). (`udid`, range/enum: `6 bytes`).
    pub udid: Option<Vec<u8>>,
    /// Optional inner dual-subframe safety payload (empty in 12B transport default). (`safetydata`, range/enum: `0..=254 bytes`).
    pub safetydata: Option<Vec<u8>>,
}

impl<'a> OpensafetyudpSpec {
    /// Applies a single parsed `opensafetyudp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("cyclic", FieldVal::Bool(v)) => self.cyclic = Some(*v),
            ("cyclic", FieldVal::Flag) => self.cyclic = Some(true),
            ("counter", FieldVal::U64(v)) => {
                self.counter = Some(u16::try_from(*v).map_err(|_| "counter out of range")?)
            }
            ("sender", FieldVal::U64(v)) => {
                self.sender = Some(u32::try_from(*v).map_err(|_| "sender out of range")?)
            }
            ("datapoint", FieldVal::U64(v)) => {
                self.datapoint = Some(u16::try_from(*v).map_err(|_| "datapoint out of range")?)
            }
            ("saddr", FieldVal::U64(v)) => {
                self.saddr = Some(u16::try_from(*v).map_err(|_| "saddr out of range")?)
            }
            ("domain", FieldVal::U64(v)) => {
                self.domain = Some(u16::try_from(*v).map_err(|_| "domain out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("ct", FieldVal::U64(v)) => {
                self.ct = Some(u16::try_from(*v).map_err(|_| "ct out of range")?)
            }
            ("udid", FieldVal::Bytes(v)) => self.udid = Some(v.clone()),
            ("safetydata", FieldVal::Bytes(v)) => self.safetydata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
