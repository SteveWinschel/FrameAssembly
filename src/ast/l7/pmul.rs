//! NATO ACP 142 P_Mul Reliable Multicast (`pmul`) Abstract Syntax Tree definitions.
//!
//! Standard: NATO ACP 142 (P_Mul Protocol for Multicast Transfer). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// NATO ACP 142 P_Mul Reliable Multicast (`pmul`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PmulSpec {
    /// Total P_Mul PDU length (`length`, range/enum: `14..65535`).
    pub length: Option<u16>,
    /// Message priority (`priority`, range/enum: `0..7`).
    pub priority: Option<u8>,
    /// P_Mul PDU type (0=Data, 1=Ack, 2=Address, 3=Discard) (`pdutype`, range/enum: `0..6`).
    pub pdutype: Option<u8>,
    /// Message identifier (`msid`, range/enum: `0..4294967295`).
    pub msid: Option<u32>,
    /// PDU sequence number (`seqno`, range/enum: `0..65535`).
    pub seqno: Option<u16>,
    /// Total PDUs in message (`nopdus`, range/enum: `0..65535`).
    pub nopdus: Option<u16>,
    /// Header checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Compressed/segmented ACP142 payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> PmulSpec {
    /// Applies a single parsed `pmul` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u8::try_from(*v).map_err(|_| "priority out of range")?);
            }
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?);
            }
            ("msid", FieldVal::U64(v)) => {
                self.msid = Some(u32::try_from(*v).map_err(|_| "msid out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("nopdus", FieldVal::U64(v)) => {
                self.nopdus = Some(u16::try_from(*v).map_err(|_| "nopdus out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
