//! Host Identity Protocol v2 (HIP) (`hip`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 7401 / RFC 5770 (UDP 10500). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Host Identity Protocol v2 (HIP) (`hip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HipSpec {
    /// Next Header (59 = No Next Header) (`nexthdr`, range/enum: `0..255`).
    pub nexthdr: Option<u8>,
    /// Header length in 8-byte units minus 1 (`hdrlen`, range/enum: `4..255`).
    pub hdrlen: Option<u8>,
    /// Packet type (1=I1, 2=R1, 3=I2, 4=R2, 16=UPDATE, 17=NOTIFY, 18=CLOSE) (`pkttype`, range/enum: `1..20`).
    pub pkttype: Option<u8>,
    /// Shorthand for pkttype=1 (I1) (`i1`, range/enum: `bool`).
    pub i1: Option<bool>,
    /// Shorthand for pkttype=2 (R1) (`r1`, range/enum: `bool`).
    pub r1: Option<bool>,
    /// Shorthand for pkttype=3 (I2) (`i2`, range/enum: `bool`).
    pub i2: Option<bool>,
    /// Shorthand for pkttype=4 (R2) (`r2`, range/enum: `bool`).
    pub r2: Option<bool>,
    /// Shorthand for pkttype=16 (UPDATE) (`update`, range/enum: `bool`).
    pub update: Option<bool>,
    /// Shorthand for pkttype=17 (NOTIFY) (`notify`, range/enum: `bool`).
    pub notify: Option<bool>,
    /// HIP version (2 = RFC 7401) (`version`, range/enum: `1..2`).
    pub version: Option<u8>,
    /// HIP Controls bitmask (`controls`, range/enum: `0..65535`).
    pub controls: Option<u16>,
    /// Pseudo-header ones-complement checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Sender 128-bit HIT (`senderhit`, range/enum: `16 bytes`).
    pub senderhit: Option<Vec<u8>>,
    /// Receiver 128-bit HIT (`receiverhit`, range/enum: `16 bytes`).
    pub receiverhit: Option<Vec<u8>>,
}

impl<'a> HipSpec {
    /// Applies a single parsed `hip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nexthdr", FieldVal::U64(v)) => {
                self.nexthdr = Some(u8::try_from(*v).map_err(|_| "nexthdr out of range")?)
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?)
            }
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?)
            }
            ("i1", FieldVal::Bool(v)) => self.i1 = Some(*v),
            ("i1", FieldVal::Flag) => self.i1 = Some(true),
            ("r1", FieldVal::Bool(v)) => self.r1 = Some(*v),
            ("r1", FieldVal::Flag) => self.r1 = Some(true),
            ("i2", FieldVal::Bool(v)) => self.i2 = Some(*v),
            ("i2", FieldVal::Flag) => self.i2 = Some(true),
            ("r2", FieldVal::Bool(v)) => self.r2 = Some(*v),
            ("r2", FieldVal::Flag) => self.r2 = Some(true),
            ("update", FieldVal::Bool(v)) => self.update = Some(*v),
            ("update", FieldVal::Flag) => self.update = Some(true),
            ("notify", FieldVal::Bool(v)) => self.notify = Some(*v),
            ("notify", FieldVal::Flag) => self.notify = Some(true),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("controls", FieldVal::U64(v)) => {
                self.controls = Some(u16::try_from(*v).map_err(|_| "controls out of range")?)
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("senderhit", FieldVal::Bytes(v)) => self.senderhit = Some(v.clone()),
            ("receiverhit", FieldVal::Bytes(v)) => self.receiverhit = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
