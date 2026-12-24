//! OmniPeek / AiroPeek Remote 802.11 Capture (`peekremote`) Abstract Syntax Tree definitions.
//!
//! Standard: WildPackets/Savvius OmniPeek PeekRemote protocol (Wireshark packet-peekremote.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// OmniPeek / AiroPeek Remote 802.11 Capture (`peekremote`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeekremoteSpec {
    /// 802.11 radio channel (`channel`, range/enum: `0..255`).
    pub channel: Option<u8>,
    /// Signal strength (dBm) (`signaldbm`, range/enum: `-128..127`).
    pub signaldbm: Option<i8>,
    /// Noise level (dBm) (`noisedbm`, range/enum: `-128..127`).
    pub noisedbm: Option<i8>,
    /// Original 802.11 frame length (`packetlen`, range/enum: `0..65535`).
    pub packetlen: Option<u16>,
    /// Captured slice length (`slicelen`, range/enum: `0..65535`).
    pub slicelen: Option<u16>,
    /// PeekRemote capture flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Encapsulated IEEE 802.11 frame (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> PeekremoteSpec {
    /// Applies a single parsed `peekremote` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u8::try_from(*v).map_err(|_| "channel out of range")?);
            }
            ("signaldbm", FieldVal::I64(v)) => {
                self.signaldbm = Some(i8::try_from(*v).map_err(|_| "signaldbm out of range")?);
            }
            ("noisedbm", FieldVal::I64(v)) => {
                self.noisedbm = Some(i8::try_from(*v).map_err(|_| "noisedbm out of range")?);
            }
            ("packetlen", FieldVal::U64(v)) => {
                self.packetlen = Some(u16::try_from(*v).map_err(|_| "packetlen out of range")?);
            }
            ("slicelen", FieldVal::U64(v)) => {
                self.slicelen = Some(u16::try_from(*v).map_err(|_| "slicelen out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
