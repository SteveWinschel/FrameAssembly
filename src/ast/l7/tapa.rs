//! Trapeze Access Point Access Protocol (TAPA) (`tapa`) Abstract Syntax Tree definitions.
//!
//! Standard: Trapeze Networks / Juniper Mobility TAPA (UDP 5000). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Trapeze Access Point Access Protocol (TAPA) (`tapa`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TapaSpec {
    /// 4-bit TAPA tunnel version nibble (`tapaver`, range/enum: `0..=15`).
    pub tapaver: Option<u8>,
    /// 4-bit TAPA reserved/five nibble (`tapafive`, range/enum: `0..=15`).
    pub tapafive: Option<u8>,
    /// TAPA tunnel packet type (`tapatype`, range/enum: `1..=6`).
    pub tapatype: Option<u8>,
    /// 8-byte tunnel zeroes/control word (`zeroes`, range/enum: `8 bytes hex`).
    pub zeroes: Option<Vec<u8>>,
    /// Inner tunnel destination MAC (`tdstmac`, range/enum: `MAC address`).
    pub tdstmac: Option<[u8; 6]>,
    /// Inner tunnel source MAC (`tsrcmac`, range/enum: `MAC address`).
    pub tsrcmac: Option<[u8; 6]>,
    /// TAPA tunnel sequence number (`tapaseq`, range/enum: `0..=65535`).
    pub tapaseq: Option<u16>,
    /// TAPA inner length field (`tapalen`, range/enum: `0..=65535`).
    pub tapalen: Option<u16>,
    /// Trailing tunnel payload bytes (`bodyhex`, range/enum: `0..1200 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
    /// Convenience flag setting tapatype=1 (`discover`, range/enum: `true|false`).
    pub discover: Option<bool>,
}

impl<'a> TapaSpec {
    /// Applies a single parsed `tapa` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tapaver", FieldVal::U64(v)) => {
                self.tapaver = Some(u8::try_from(*v).map_err(|_| "tapaver out of range")?)
            }
            ("tapafive", FieldVal::U64(v)) => {
                self.tapafive = Some(u8::try_from(*v).map_err(|_| "tapafive out of range")?)
            }
            ("tapatype", FieldVal::U64(v)) => {
                self.tapatype = Some(u8::try_from(*v).map_err(|_| "tapatype out of range")?)
            }
            ("zeroes", FieldVal::Bytes(v)) => self.zeroes = Some(v.clone()),
            ("tdstmac", FieldVal::Mac(v)) => self.tdstmac = Some(*v),
            ("tsrcmac", FieldVal::Mac(v)) => self.tsrcmac = Some(*v),
            ("tapaseq", FieldVal::U64(v)) => {
                self.tapaseq = Some(u16::try_from(*v).map_err(|_| "tapaseq out of range")?)
            }
            ("tapalen", FieldVal::U64(v)) => {
                self.tapalen = Some(u16::try_from(*v).map_err(|_| "tapalen out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            ("discover", FieldVal::Bool(v)) => self.discover = Some(*v),
            ("discover", FieldVal::Flag) => self.discover = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
