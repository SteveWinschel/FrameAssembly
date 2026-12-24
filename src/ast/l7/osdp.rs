//! Open Supervised Device Protocol (SIA OSDP v2.2) (`osdp`) Abstract Syntax Tree definitions.
//!
//! Standard: SIA OSDP v2.2 / IEC 60839-11-5 (<https://www.securityindustry.org/industry-standards/osdp/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Open Supervised Device Protocol (SIA OSDP v2.2) (`osdp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OsdpSpec {
    /// Start of Message byte (0x53) (`som`, range/enum: `0x53..=0x53`).
    pub som: Option<u8>,
    /// PD address (MSB=1 indicates reply) (`addr`, range/enum: `0..=126`).
    pub addr: Option<u8>,
    /// Total packet length LE incl. CRC (`pktlen`, range/enum: `7..=65535`).
    pub pktlen: Option<u16>,
    /// Message sequence number (CTRL bits 0-1) (`seqno`, range/enum: `0..=3`).
    pub seqno: Option<u8>,
    /// Use CRC-16/CCITT (CTRL bit 2) vs 8-bit checksum (`usecrc`, range/enum: `true|false`).
    pub usecrc: Option<bool>,
    /// Security Control Block present (CTRL bit 3) (`scb`, range/enum: `true|false`).
    pub scb: Option<bool>,
    /// Command/Reply byte (0x60=POLL, 0x40=ACK) (`cmd`, range/enum: `0x40..=0xFE`).
    pub cmd: Option<u8>,
    /// Command/Reply data payload (`cmddata`, range/enum: `0..1024 bytes`).
    pub cmddata: Option<Vec<u8>>,
    /// Optional CRC-16/checksum override (`checkval`, range/enum: `0..=65535`).
    pub checkval: Option<u16>,
}

impl<'a> OsdpSpec {
    /// Applies a single parsed `osdp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("som", FieldVal::U64(v)) => {
                self.som = Some(u8::try_from(*v).map_err(|_| "som out of range")?);
            }
            ("addr", FieldVal::U64(v)) => {
                self.addr = Some(u8::try_from(*v).map_err(|_| "addr out of range")?);
            }
            ("pktlen", FieldVal::U64(v)) => {
                self.pktlen = Some(u16::try_from(*v).map_err(|_| "pktlen out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u8::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("usecrc", FieldVal::Bool(v)) => self.usecrc = Some(*v),
            ("usecrc", FieldVal::Flag) => self.usecrc = Some(true),
            ("scb", FieldVal::Bool(v)) => self.scb = Some(*v),
            ("scb", FieldVal::Flag) => self.scb = Some(true),
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?);
            }
            ("cmddata", FieldVal::Bytes(v)) => self.cmddata = Some(v.clone()),
            ("checkval", FieldVal::U64(v)) => {
                self.checkval = Some(u16::try_from(*v).map_err(|_| "checkval out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
