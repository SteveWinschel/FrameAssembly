//! Inter-Domain Routing Protocol (ISO/IEC 10747 IDRP) (`idrp`) Abstract Syntax Tree definitions.
//!
//! Standard: ISO/IEC 10747:1993 (IANA 45). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Inter-Domain Routing Protocol (ISO/IEC 10747 IDRP) (`idrp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IdrpSpec {
    /// Network layer protocol ID (0x85=IDRP) (`pid`, range/enum: `0..255`).
    pub pid: Option<u8>,
    /// Total IDRP BIS-PDU length (`pdulen`, range/enum: `29..65535`).
    pub pdulen: Option<u16>,
    /// PDU type (1=Open, 2=Update, 3=Error, 4=Keepalive, 5=Cease, 6=RIBRefresh) (`pdutype`, range/enum: `1..6`).
    pub pdutype: Option<u8>,
    /// BIS-PDU sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// BIS-PDU acknowledgment number (`acknum32`, range/enum: `0..4294967295`).
    pub acknum32: Option<u32>,
    /// Configuration offset (`coffset`, range/enum: `0..255`).
    pub coffset: Option<u8>,
    /// 16-byte validation/signature field (`validation`, range/enum: `bytes`).
    pub validation: Option<Vec<u8>>,
}

impl<'a> IdrpSpec {
    /// Applies a single parsed `idrp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pid", FieldVal::U64(v)) => {
                self.pid = Some(u8::try_from(*v).map_err(|_| "pid out of range")?);
            }
            ("pdulen", FieldVal::U64(v)) => {
                self.pdulen = Some(u16::try_from(*v).map_err(|_| "pdulen out of range")?);
            }
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("acknum32", FieldVal::U64(v)) => {
                self.acknum32 = Some(u32::try_from(*v).map_err(|_| "acknum32 out of range")?);
            }
            ("coffset", FieldVal::U64(v)) => {
                self.coffset = Some(u8::try_from(*v).map_err(|_| "coffset out of range")?);
            }
            ("validation", FieldVal::Bytes(v)) => self.validation = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
