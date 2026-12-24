//! Reliable UDP (RUDP, draft-ietf-sigtran-reliable-udp) (`rudp`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-ietf-sigtran-reliable-udp-00 (Cisco/Bova RUDP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Reliable UDP (RUDP, draft-ietf-sigtran-reliable-udp) (`rudp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RudpSpec {
    /// RUDP flags (0x80=SYN, 0x40=ACK, 0x20=EAK, 0x10=RST, 0x08=NUL) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// RUDP header length (`hlen`, range/enum: `6..255`).
    pub hlen: Option<u8>,
    /// Sequence number (`seqno`, range/enum: `0..255`).
    pub seqno: Option<u8>,
    /// Acknowledgement number (`ackno`, range/enum: `0..255`).
    pub ackno: Option<u8>,
    /// Optional header/data checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// Encapsulated RUDP payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> RudpSpec {
    /// Applies a single parsed `rudp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("hlen", FieldVal::U64(v)) => {
                self.hlen = Some(u8::try_from(*v).map_err(|_| "hlen out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u8::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("ackno", FieldVal::U64(v)) => {
                self.ackno = Some(u8::try_from(*v).map_err(|_| "ackno out of range")?);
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
