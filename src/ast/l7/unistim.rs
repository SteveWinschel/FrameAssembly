//! Nortel/Avaya UNISTIM IP Phone Protocol (`unistim`) Abstract Syntax Tree definitions.
//!
//! Standard: Nortel UNISTIM Protocol (UDP 5000/5001, Wireshark packet-unistim.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Nortel/Avaya UNISTIM IP Phone Protocol (`unistim`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnistimSpec {
    /// UNISTIM RUDP sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// Packet type (0=NAK, 1=ACK, 2=DATA) (`pkttype`, range/enum: `0..255`).
    pub pkttype: Option<u8>,
    /// Destination/source address byte (`add`, range/enum: `0..255`).
    pub add: Option<u8>,
    /// UNISTIM command payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> UnistimSpec {
    /// Applies a single parsed `unistim` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("pkttype", FieldVal::U64(v)) => {
                self.pkttype = Some(u8::try_from(*v).map_err(|_| "pkttype out of range")?);
            }
            ("add", FieldVal::U64(v)) => {
                self.add = Some(u8::try_from(*v).map_err(|_| "add out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
