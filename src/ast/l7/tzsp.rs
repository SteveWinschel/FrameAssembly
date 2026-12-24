//! Tazmen Sniffer Protocol (TZSP) (`tzsp`) Abstract Syntax Tree definitions.
//!
//! Standard: Tazmen Sniffer Protocol v1 (MikroTik/Network Sensors, UDP 37008). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Tazmen Sniffer Protocol (TZSP) (`tzsp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TzspSpec {
    /// TZSP protocol version byte (1) (`tzspver`, range/enum: `1..=1`).
    pub tzspver: Option<u8>,
    /// TZSP packet type (0=Received tag list, 1=Packet for transmit, 2=Reserved, 3=Config, 4=Keepalive, 5=Port opener) (`tzsptype`, range/enum: `0..=5`).
    pub tzsptype: Option<u8>,
    /// Encapsulated link type (1=Ethernet, 18=IEEE 802.11, 127=Radiotap) (`encap`, range/enum: `1..=127`).
    pub encap: Option<u16>,
    /// Optional Tag 10/11 signal strength (dBm) (`rssi`, range/enum: `-128..=127`).
    pub rssi: Option<i8>,
    /// Optional Tag 11 SNR (`snr`, range/enum: `0..=255`).
    pub snr: Option<u8>,
    /// Optional Tag 12 data rate (`rate`, range/enum: `0..=255`).
    pub rate: Option<u8>,
    /// Optional Tag 13 hardware timestamp (`timestamp`, range/enum: `0..=4294967295`).
    pub timestamp: Option<u32>,
    /// Optional Tag 18 wireless channel (`channel`, range/enum: `0..=255`).
    pub channel: Option<u8>,
    /// Optional Tag 17 FCS error flag (`fcsstatus`, range/enum: `0..=1`).
    pub fcsstatus: Option<u8>,
    /// Optional Tag 60 sensor MAC address (`sensormac`, range/enum: `MAC address`).
    pub sensormac: Option<[u8; 6]>,
    /// Optional custom encapsulated frame bytes (`innerhex`, range/enum: `0..1514 bytes hex`).
    pub innerhex: Option<Vec<u8>>,
}

impl<'a> TzspSpec {
    /// Applies a single parsed `tzsp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tzspver", FieldVal::U64(v)) => {
                self.tzspver = Some(u8::try_from(*v).map_err(|_| "tzspver out of range")?)
            }
            ("tzsptype", FieldVal::U64(v)) => {
                self.tzsptype = Some(u8::try_from(*v).map_err(|_| "tzsptype out of range")?)
            }
            ("encap", FieldVal::U64(v)) => {
                self.encap = Some(u16::try_from(*v).map_err(|_| "encap out of range")?)
            }
            ("rssi", FieldVal::I64(v)) => {
                self.rssi = Some(i8::try_from(*v).map_err(|_| "rssi out of range")?)
            }
            ("snr", FieldVal::U64(v)) => {
                self.snr = Some(u8::try_from(*v).map_err(|_| "snr out of range")?)
            }
            ("rate", FieldVal::U64(v)) => {
                self.rate = Some(u8::try_from(*v).map_err(|_| "rate out of range")?)
            }
            ("timestamp", FieldVal::U64(v)) => {
                self.timestamp = Some(u32::try_from(*v).map_err(|_| "timestamp out of range")?)
            }
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u8::try_from(*v).map_err(|_| "channel out of range")?)
            }
            ("fcsstatus", FieldVal::U64(v)) => {
                self.fcsstatus = Some(u8::try_from(*v).map_err(|_| "fcsstatus out of range")?)
            }
            ("sensormac", FieldVal::Mac(v)) => self.sensormac = Some(*v),
            ("innerhex", FieldVal::Bytes(v)) => self.innerhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
