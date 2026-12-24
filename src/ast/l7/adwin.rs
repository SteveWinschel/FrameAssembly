//! ADwin Communication Protocol (`adwin`) Abstract Syntax Tree definitions.
//!
//! Standard: Jager ADwin Real-Time DAQ UDP Protocol (UDP 6543). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// ADwin Communication Protocol (`adwin`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AdwinSpec {
    /// ADwin packet type (`pkttype`, range/enum: `0..4294967295`).
    pub pkttype: Option<u32>,
    /// Command status word (`status`, range/enum: `0..4294967295`).
    pub status: Option<u32>,
    /// Packet index counter (`pktindex`, range/enum: `0..4294967295`).
    pub pktindex: Option<u32>,
    /// First 32-bit operand (`val1`, range/enum: `0..4294967295`).
    pub val1: Option<u32>,
    /// Second 32-bit operand (`val2`, range/enum: `0..4294967295`).
    pub val2: Option<u32>,
    /// Third 32-bit operand (`val3`, range/enum: `0..4294967295`).
    pub val3: Option<u32>,
    /// Data block size (`blocksize`, range/enum: `0..65535`).
    pub blocksize: Option<u32>,
    /// ADwin memory address (`address`, range/enum: `0..4294967295`).
    pub address: Option<u32>,
    /// Element count (`count`, range/enum: `0..65535`).
    pub count: Option<u32>,
    /// FIFO channel number (`fifono`, range/enum: `0..255`).
    pub fifono: Option<u32>,
}

impl<'a> AdwinSpec {
    /// Applies a single parsed `adwin` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u32::try_from(*v).map_err(|_| "pkttype out of range")?);
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u32::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("pktindex", FieldVal::U64(v)) => {
                self.pktindex = Some(u32::try_from(*v).map_err(|_| "pktindex out of range")?);
            }
            ("val1", FieldVal::U64(v)) => {
                self.val1 = Some(u32::try_from(*v).map_err(|_| "val1 out of range")?);
            }
            ("val2", FieldVal::U64(v)) => {
                self.val2 = Some(u32::try_from(*v).map_err(|_| "val2 out of range")?);
            }
            ("val3", FieldVal::U64(v)) => {
                self.val3 = Some(u32::try_from(*v).map_err(|_| "val3 out of range")?);
            }
            ("blocksize", FieldVal::U64(v)) => {
                self.blocksize = Some(u32::try_from(*v).map_err(|_| "blocksize out of range")?);
            }
            ("address", FieldVal::U64(v)) => {
                self.address = Some(u32::try_from(*v).map_err(|_| "address out of range")?);
            }
            ("count", FieldVal::U64(v)) => {
                self.count = Some(u32::try_from(*v).map_err(|_| "count out of range")?);
            }
            ("fifono", FieldVal::U64(v)) => {
                self.fifono = Some(u32::try_from(*v).map_err(|_| "fifono out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
