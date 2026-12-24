//! AUTOSAR Bus Mirroring Protocol (`busmirroring`) Abstract Syntax Tree definitions.
//!
//! Standard: AUTOSAR R20-11 Specification of Bus Mirroring (UDP 30511). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// AUTOSAR Bus Mirroring Protocol (`busmirroring`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BusmirroringSpec {
    /// AUTOSAR Bus Mirroring protocol version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Rolling frame sequence number (`seqno`, range/enum: `0..255`).
    pub seqno: Option<u8>,
    /// Header timestamp seconds (48-bit) (`sec`, range/enum: `0..281474976710655`).
    pub sec: Option<u64>,
    /// Header timestamp nanoseconds (`nsec`, range/enum: `0..999999999`).
    pub nsec: Option<u32>,
    /// Total serialized data items length (`datalen`, range/enum: `0..1450`).
    pub datalen: Option<u16>,
    /// Mirrored bus type (CAN/LIN/FlexRay) (`nettype`, range/enum: `0..255`).
    pub nettype: Option<u8>,
    /// Source network ID (`netid`, range/enum: `0..255`).
    pub netid: Option<u8>,
    /// CAN identifier (`canid`, range/enum: `0..536870911`).
    pub canid: Option<u32>,
    /// Mirrored frame payload length (`dlc`, range/enum: `0..64`).
    pub dlc: Option<u8>,
    /// Serialized mirrored bus items (`data`, range/enum: `0..1400B`).
    pub data: Option<Vec<u8>>,
}

impl<'a> BusmirroringSpec {
    /// Applies a single parsed `busmirroring` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u8::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("sec", FieldVal::U64(v)) => self.sec = Some(*v),
            ("nsec", FieldVal::U64(v)) => {
                self.nsec = Some(u32::try_from(*v).map_err(|_| "nsec out of range")?);
            }
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u16::try_from(*v).map_err(|_| "datalen out of range")?);
            }
            ("nettype", FieldVal::U64(v)) => {
                self.nettype = Some(u8::try_from(*v).map_err(|_| "nettype out of range")?);
            }
            ("netid", FieldVal::U64(v)) => {
                self.netid = Some(u8::try_from(*v).map_err(|_| "netid out of range")?);
            }
            ("canid", FieldVal::U64(v)) => {
                self.canid = Some(u32::try_from(*v).map_err(|_| "canid out of range")?);
            }
            ("dlc", FieldVal::U64(v)) => {
                self.dlc = Some(u8::try_from(*v).map_err(|_| "dlc out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
