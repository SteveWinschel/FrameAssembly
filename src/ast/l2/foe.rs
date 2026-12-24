//! File Access over EtherCAT (FoE) (`foe`) Abstract Syntax Tree definitions.
//!
//! Standard: ETG.1000.6 FoE / IEC 61158-6-12 (EtherCAT Mailbox Type 0x04). Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// File Access over EtherCAT (FoE) (`foe`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FoeSpec {
    /// EtherCAT station address (ADP) (`adp`, range/enum: `0..65535`).
    pub adp: Option<u16>,
    /// Mailbox offset address (ADO, e.g. 0x1000) (`ado`, range/enum: `0..65535`).
    pub ado: Option<u16>,
    /// Mailbox priority (`mbprio`, range/enum: `0..3`).
    pub mbprio: Option<u8>,
    /// Mailbox counter (`mbcnt`, range/enum: `1..7`).
    pub mbcnt: Option<u8>,
    /// FoE opcode (1=RRQ, 2=WRQ, 3=DATA, 4=ACK, 5=ERR, 6=BUSY) (`opcode`, range/enum: `1..6`).
    pub opcode: Option<u8>,
    /// Password (RRQ/WRQ) or PacketNo (DATA/ACK) or ErrCode (ERR) (`password`, range/enum: `0..4294967295`).
    pub password: Option<u32>,
    /// Working counter (`wkc`, range/enum: `0..65535`).
    pub wkc: Option<u16>,
    /// Filename, file chunk, or error text (`foedata`, range/enum: `bytes`).
    pub foedata: Option<Vec<u8>>,
}

impl<'a> FoeSpec {
    /// Applies a single parsed `foe` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("adp", FieldVal::U64(v)) => {
                self.adp = Some(u16::try_from(*v).map_err(|_| "adp out of range")?);
            }
            ("ado", FieldVal::U64(v)) => {
                self.ado = Some(u16::try_from(*v).map_err(|_| "ado out of range")?);
            }
            ("mbprio", FieldVal::U64(v)) => {
                self.mbprio = Some(u8::try_from(*v).map_err(|_| "mbprio out of range")?);
            }
            ("mbcnt", FieldVal::U64(v)) => {
                self.mbcnt = Some(u8::try_from(*v).map_err(|_| "mbcnt out of range")?);
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("password", FieldVal::U64(v)) => {
                self.password = Some(u32::try_from(*v).map_err(|_| "password out of range")?);
            }
            ("wkc", FieldVal::U64(v)) => {
                self.wkc = Some(u16::try_from(*v).map_err(|_| "wkc out of range")?);
            }
            ("foedata", FieldVal::Bytes(v)) => self.foedata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
