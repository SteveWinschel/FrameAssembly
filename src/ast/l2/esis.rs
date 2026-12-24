//! ISO 9542 End System to Intermediate System (ES-IS) (`esis`) Abstract Syntax Tree definitions.
//!
//! Standard: ISO/IEC 9542 / RFC 995. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ISO 9542 End System to Intermediate System (ES-IS) (`esis`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EsisSpec {
    /// Network Layer Protocol ID (0x82 = ES-IS) (`nlpid`, range/enum: `0x82..0x82`).
    pub nlpid: Option<u8>,
    /// Header length indicator in octets (`hdrlen`, range/enum: `9..254`).
    pub hdrlen: Option<u8>,
    /// ES-IS version (1) (`version`, range/enum: `1..255`).
    pub version: Option<u8>,
    /// Reserved byte (`reserved`, range/enum: `0..255`).
    pub reserved: Option<u8>,
    /// PDU type (2=ESH, 4=ISH, 6=RD) (`pdutype`, range/enum: `2..6`).
    pub pdutype: Option<u8>,
    /// Shorthand for End System Hello (2) (`esh`, range/enum: `bool`).
    pub esh: Option<bool>,
    /// Shorthand for Intermediate System Hello (4) (`ish`, range/enum: `bool`).
    pub ish: Option<bool>,
    /// Shorthand for Redirect (6) (`rd`, range/enum: `bool`).
    pub rd: Option<bool>,
    /// Holding time in seconds (`holdtime`, range/enum: `0..65535`).
    pub holdtime: Option<u16>,
    /// Fletcher checksum (0 = omitted) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Number of NSAP addresses in ESH (`numaddrs`, range/enum: `0..255`).
    pub numaddrs: Option<u8>,
    /// End-system or NET NSAP address (`nsap`, range/enum: `1..20 bytes`).
    pub nsap: Option<Vec<u8>>,
    /// Subnetwork Point of Attachment (RD) (`snpa`, range/enum: `MAC`).
    pub snpa: Option<[u8; 6]>,
}

impl<'a> EsisSpec {
    /// Applies a single parsed `esis` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nlpid", FieldVal::U64(v)) => {
                self.nlpid = Some(u8::try_from(*v).map_err(|_| "nlpid out of range")?)
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("reserved", FieldVal::U64(v)) => {
                self.reserved = Some(u8::try_from(*v).map_err(|_| "reserved out of range")?)
            }
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?)
            }
            ("esh", FieldVal::Bool(v)) => self.esh = Some(*v),
            ("esh", FieldVal::Flag) => self.esh = Some(true),
            ("ish", FieldVal::Bool(v)) => self.ish = Some(*v),
            ("ish", FieldVal::Flag) => self.ish = Some(true),
            ("rd", FieldVal::Bool(v)) => self.rd = Some(*v),
            ("rd", FieldVal::Flag) => self.rd = Some(true),
            ("holdtime", FieldVal::U64(v)) => {
                self.holdtime = Some(u16::try_from(*v).map_err(|_| "holdtime out of range")?)
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("numaddrs", FieldVal::U64(v)) => {
                self.numaddrs = Some(u8::try_from(*v).map_err(|_| "numaddrs out of range")?)
            }
            ("nsap", FieldVal::Bytes(v)) => self.nsap = Some(v.clone()),
            ("snpa", FieldVal::Mac(v)) => self.snpa = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
