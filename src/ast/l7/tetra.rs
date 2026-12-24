//! TETRA Digital Radio Protocol (UDP) (`tetra`) Abstract Syntax Tree definitions.
//!
//! Standard: ETSI EN 300 392-2 TETRA V+D over Osmocom UDP 7074. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// TETRA Digital Radio Protocol (UDP) (`tetra`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TetraSpec {
    /// TETRA logical channel type (`channeltype`, range/enum: `0..15`).
    pub channeltype: Option<u8>,
    /// MAC/LLC PDU type (`pdutype`, range/enum: `0..7`).
    pub pdutype: Option<u8>,
    /// Address type (SSI/USSI/SMI) (`addrtype`, range/enum: `0..7`).
    pub addrtype: Option<u8>,
    /// Short Subscriber Identity (24-bit) (`ssi`, range/enum: `0..16777215`).
    pub ssi: Option<u32>,
    /// Mobile Country Code (10-bit) (`mcc`, range/enum: `0..1023`).
    pub mcc: Option<u16>,
    /// Mobile Network Code (14-bit) (`mnc`, range/enum: `0..16383`).
    pub mnc: Option<u16>,
    /// Location Area code (`la`, range/enum: `0..16383`).
    pub la: Option<u16>,
    /// BS Colour Code (`colourcode`, range/enum: `0..63`).
    pub colourcode: Option<u8>,
    /// TDMA slot index (`timeslot`, range/enum: `1..4`).
    pub timeslot: Option<u8>,
    /// TDMA frame number (`framenum`, range/enum: `1..18`).
    pub framenum: Option<u8>,
    /// Raw TETRA L2/CMCE/SNDCP bit payload (`bodyhex`, range/enum: `bytes`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> TetraSpec {
    /// Applies a single parsed `tetra` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("channeltype", FieldVal::U64(v)) => {
                self.channeltype = Some(u8::try_from(*v).map_err(|_| "channeltype out of range")?)
            }
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?)
            }
            ("addrtype", FieldVal::U64(v)) => {
                self.addrtype = Some(u8::try_from(*v).map_err(|_| "addrtype out of range")?)
            }
            ("ssi", FieldVal::U64(v)) => {
                self.ssi = Some(u32::try_from(*v).map_err(|_| "ssi out of range")?)
            }
            ("mcc", FieldVal::U64(v)) => {
                self.mcc = Some(u16::try_from(*v).map_err(|_| "mcc out of range")?)
            }
            ("mnc", FieldVal::U64(v)) => {
                self.mnc = Some(u16::try_from(*v).map_err(|_| "mnc out of range")?)
            }
            ("la", FieldVal::U64(v)) => {
                self.la = Some(u16::try_from(*v).map_err(|_| "la out of range")?)
            }
            ("colourcode", FieldVal::U64(v)) => {
                self.colourcode = Some(u8::try_from(*v).map_err(|_| "colourcode out of range")?)
            }
            ("timeslot", FieldVal::U64(v)) => {
                self.timeslot = Some(u8::try_from(*v).map_err(|_| "timeslot out of range")?)
            }
            ("framenum", FieldVal::U64(v)) => {
                self.framenum = Some(u8::try_from(*v).map_err(|_| "framenum out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
