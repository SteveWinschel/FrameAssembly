//! PacketCable Key Management (`pktc`) Abstract Syntax Tree definitions.
//!
//! Standard: PacketCable PKT-SP-SEC. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// PacketCable Key Management (`pktc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PktcSpec {
    /// Key Management Message ID (1=WakeUp, 2=APReq, 3=APRep, 5=Rekey, 7=Error) (`kmmid`, range/enum: `0..255`).
    pub kmmid: Option<u8>,
    /// Domain of Interpretation (1=IPsec, 2=SNMPv3, 3=SRTP) (`doi`, range/enum: `0..255`).
    pub doi: Option<u8>,
    /// Version nibble pair (0x10=1.0) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Error code for KMM Error message (`errcode`, range/enum: `0..65535`).
    pub errcode: Option<u16>,
    /// Set KMM ID 0x01 (WakeUp) (`wakeup`, range/enum: `bool`).
    pub wakeup: bool,
    /// Set KMM ID 0x02 (AP-REQ) (`apreq`, range/enum: `bool`).
    pub apreq: bool,
    /// Set KMM ID 0x03 (AP-REP) (`aprep`, range/enum: `bool`).
    pub aprep: bool,
    /// Set KMM ID 0x05 (Rekey) (`rekey`, range/enum: `bool`).
    pub rekey: bool,
    /// Set KMM ID 0x07 (Error) (`err`, range/enum: `bool`).
    pub err: bool,
    /// Optional Kerberos/SA payload bytes (`body`, range/enum: `hex bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> PktcSpec {
    /// Applies a single parsed `pktc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("kmmid", FieldVal::U64(v)) => {
                self.kmmid = Some(u8::try_from(*v).map_err(|_| "kmmid out of range")?)
            }
            ("doi", FieldVal::U64(v)) => {
                self.doi = Some(u8::try_from(*v).map_err(|_| "doi out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("errcode", FieldVal::U64(v)) => {
                self.errcode = Some(u16::try_from(*v).map_err(|_| "errcode out of range")?)
            }
            ("wakeup", FieldVal::Flag) => self.wakeup = true,
            ("apreq", FieldVal::Flag) => self.apreq = true,
            ("aprep", FieldVal::Flag) => self.aprep = true,
            ("rekey", FieldVal::Flag) => self.rekey = true,
            ("err", FieldVal::Flag) => self.err = true,
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
