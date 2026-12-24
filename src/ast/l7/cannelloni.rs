//! Cannelloni CAN-over-UDP (`cannelloni`) Abstract Syntax Tree definitions.
//!
//! Standard: Cannelloni Open Spec (<https://github.com/mguentner/cannelloni>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Cannelloni CAN-over-UDP (`cannelloni`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CannelloniSpec {
    /// Cannelloni protocol version (`canver`, range/enum: `1..=2`).
    pub canver: Option<u8>,
    /// Opcode (0=DATA, 1=ACK, 2=NACK) (`opcode`, range/enum: `0..=2`).
    pub opcode: Option<u8>,
    /// Rolling sequence number (`seqno`, range/enum: `0..=255`).
    pub seqno: Option<u8>,
    /// Number of CAN frames in packet (`count`, range/enum: `0..=256`).
    pub count: Option<u16>,
    /// CAN arbitration ID + EFF/RTR/ERR bits (`canid`, range/enum: `0..=0x9FFFFFFF`).
    pub canid: Option<u32>,
    /// CAN data length (<=8 classic, <=64 FD) (`canlen`, range/enum: `0..=64`).
    pub canlen: Option<u8>,
    /// CAN FD flags byte (if FD) (`canflags`, range/enum: `0..=255`).
    pub canflags: Option<u8>,
    /// CAN frame payload bytes (`candata`, range/enum: `0..64 bytes`).
    pub candata: Option<Vec<u8>>,
}

impl<'a> CannelloniSpec {
    /// Applies a single parsed `cannelloni` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("canver", FieldVal::U64(v)) => {
                self.canver = Some(u8::try_from(*v).map_err(|_| "canver out of range")?);
            }
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u8::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("count", FieldVal::U64(v)) => {
                self.count = Some(u16::try_from(*v).map_err(|_| "count out of range")?);
            }
            ("canid", FieldVal::U64(v)) => {
                self.canid = Some(u32::try_from(*v).map_err(|_| "canid out of range")?);
            }
            ("canlen", FieldVal::U64(v)) => {
                self.canlen = Some(u8::try_from(*v).map_err(|_| "canlen out of range")?);
            }
            ("canflags", FieldVal::U64(v)) => {
                self.canflags = Some(u8::try_from(*v).map_err(|_| "canflags out of range")?);
            }
            ("candata", FieldVal::Bytes(v)) => self.candata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
