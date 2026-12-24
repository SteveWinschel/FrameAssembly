//! Thread Radio Encapsulation Link (TREL) (`trel`) Abstract Syntax Tree definitions.
//!
//! Standard: Thread 1.3+ TREL Specification (openthread.io). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Thread Radio Encapsulation Link (TREL) (`trel`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrelSpec {
    /// TREL version (`version`, range/enum: `0..7`).
    pub version: Option<u8>,
    /// ACK requested flag (`ackreq`, range/enum: `true|false`).
    pub ackreq: Option<bool>,
    /// TREL packet type (0=Broadcast, 1=Unicast, 2=Ack) (`type`, range/enum: `0..3`).
    pub r#type: Option<u8>,
    /// IEEE 802.15.4 channel (`channel`, range/enum: `11..26`).
    pub channel: Option<u8>,
    /// 16-bit PAN identifier (`panid`, range/enum: `0..65535`).
    pub panid: Option<u16>,
    /// TREL packet number (`packetno`, range/enum: `0..4294967295`).
    pub packetno: Option<u32>,
    /// Source Extended MAC address (`srcaddr`, range/enum: `8 bytes`).
    pub srcaddr: Option<Vec<u8>>,
    /// Destination Extended MAC address (unicast/ack) (`dstaddr`, range/enum: `0 or 8 bytes`).
    pub dstaddr: Option<Vec<u8>>,
    /// Encapsulated 802.15.4 frame (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> TrelSpec {
    /// Applies a single parsed `trel` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("ackreq", FieldVal::Bool(v)) => self.ackreq = Some(*v),
            ("ackreq", FieldVal::Flag) => self.ackreq = Some(true),
            ("type", FieldVal::U64(v)) => {
                self.r#type = Some(u8::try_from(*v).map_err(|_| "type out of range")?);
            }
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u8::try_from(*v).map_err(|_| "channel out of range")?);
            }
            ("panid", FieldVal::U64(v)) => {
                self.panid = Some(u16::try_from(*v).map_err(|_| "panid out of range")?);
            }
            ("packetno", FieldVal::U64(v)) => {
                self.packetno = Some(u32::try_from(*v).map_err(|_| "packetno out of range")?);
            }
            ("srcaddr", FieldVal::Bytes(v)) => self.srcaddr = Some(v.clone()),
            ("dstaddr", FieldVal::Bytes(v)) => self.dstaddr = Some(v.clone()),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
