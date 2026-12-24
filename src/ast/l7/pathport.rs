//! Pathway Connectivity Pathport DMX-over-Ethernet (`pathport`) Abstract Syntax Tree definitions.
//!
//! Standard: Pathway Connectivity Pathport protocol (Wireshark packet-pathport.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Pathway Connectivity Pathport DMX-over-Ethernet (`pathport`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PathportSpec {
    /// Pathport protocol identifier (`prot`, range/enum: `0xed01`).
    pub prot: Option<u16>,
    /// Reserved header byte (`resv`, range/enum: `0..255`).
    pub resv: Option<u8>,
    /// Pathport protocol version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Packet sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// Source device ID (`srcid`, range/enum: `0..4294967295`).
    pub srcid: Option<u32>,
    /// Destination device ID (`dstid`, range/enum: `0..4294967295`).
    pub dstid: Option<u32>,
    /// Pathport PDU type code (`pdu`, range/enum: `0..65535`).
    pub pdu: Option<u16>,
    /// PDU payload length (`len`, range/enum: `0..65535`).
    pub len: Option<u16>,
    /// Pathport PDU payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> PathportSpec {
    /// Applies a single parsed `pathport` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("prot", FieldVal::U64(v)) => {
                self.prot = Some(u16::try_from(*v).map_err(|_| "prot out of range")?);
            }
            ("resv", FieldVal::U64(v)) => {
                self.resv = Some(u8::try_from(*v).map_err(|_| "resv out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("srcid", FieldVal::U64(v)) => {
                self.srcid = Some(u32::try_from(*v).map_err(|_| "srcid out of range")?);
            }
            ("dstid", FieldVal::U64(v)) => {
                self.dstid = Some(u32::try_from(*v).map_err(|_| "dstid out of range")?);
            }
            ("pdu", FieldVal::U64(v)) => {
                self.pdu = Some(u16::try_from(*v).map_err(|_| "pdu out of range")?);
            }
            ("len", FieldVal::U64(v)) => {
                self.len = Some(u16::try_from(*v).map_err(|_| "len out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
