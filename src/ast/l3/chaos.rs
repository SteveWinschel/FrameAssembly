//! Chaosnet (CHAOS) (`chaos`) Abstract Syntax Tree definitions.
//!
//! Standard: MIT AI Memo 628 / Moon 1981 (IANA 16 / EtherType 0x0804). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Chaosnet (CHAOS) (`chaos`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ChaosSpec {
    /// Chaosnet opcode (1=RFC, 2=OPN, 3=CLS, 4=FWD, 5=ANS, 0x80=DAT) (`opcode`, range/enum: `0..255`).
    pub opcode: Option<u8>,
    /// Forwarding hop count (`fwdcnt`, range/enum: `0..15`).
    pub fwdcnt: Option<u8>,
    /// Data byte count (`bytecnt`, range/enum: `0..488`).
    pub bytecnt: Option<u16>,
    /// Destination Chaosnet address (subnet:host) (`dstaddr`, range/enum: `0..65535`).
    pub dstaddr: Option<u16>,
    /// Destination connection index (`dstidx`, range/enum: `0..65535`).
    pub dstidx: Option<u16>,
    /// Source Chaosnet address (subnet:host) (`srcaddr`, range/enum: `0..65535`).
    pub srcaddr: Option<u16>,
    /// Source connection index (`srcidx`, range/enum: `0..65535`).
    pub srcidx: Option<u16>,
    /// Packet number (`pktnum`, range/enum: `0..65535`).
    pub pktnum: Option<u16>,
    /// Acknowledged packet number (`ackpkt`, range/enum: `0..65535`).
    pub ackpkt: Option<u16>,
}

impl<'a> ChaosSpec {
    /// Applies a single parsed `chaos` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("fwdcnt", FieldVal::U64(v)) => {
                self.fwdcnt = Some(u8::try_from(*v).map_err(|_| "fwdcnt out of range")?);
            }
            ("bytecnt", FieldVal::U64(v)) => {
                self.bytecnt = Some(u16::try_from(*v).map_err(|_| "bytecnt out of range")?);
            }
            ("dstaddr", FieldVal::U64(v)) => {
                self.dstaddr = Some(u16::try_from(*v).map_err(|_| "dstaddr out of range")?);
            }
            ("dstidx", FieldVal::U64(v)) => {
                self.dstidx = Some(u16::try_from(*v).map_err(|_| "dstidx out of range")?);
            }
            ("srcaddr", FieldVal::U64(v)) => {
                self.srcaddr = Some(u16::try_from(*v).map_err(|_| "srcaddr out of range")?);
            }
            ("srcidx", FieldVal::U64(v)) => {
                self.srcidx = Some(u16::try_from(*v).map_err(|_| "srcidx out of range")?);
            }
            ("pktnum", FieldVal::U64(v)) => {
                self.pktnum = Some(u16::try_from(*v).map_err(|_| "pktnum out of range")?);
            }
            ("ackpkt", FieldVal::U64(v)) => {
                self.ackpkt = Some(u16::try_from(*v).map_err(|_| "ackpkt out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
