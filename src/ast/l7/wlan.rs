//! IEEE 802.11 Wireless LAN (via TZSP) (`wlan`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE 802.11-2020 (encapsulated in TZSP v1 encap 0x0012). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// IEEE 802.11 Wireless LAN (via TZSP) (`wlan`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WlanSpec<'a> {
    /// 802.11 frame subtype (Beacon=8, ProbeReq=4, Data=0) (`subtype`, range/enum: `0..15`).
    pub subtype: Option<u8>,
    /// 802.11 frame type (0=Mgmt, 1=Ctrl, 2=Data) (`frametype`, range/enum: `0..3`).
    pub frametype: Option<u8>,
    /// Duration/ID field (`duration`, range/enum: `0..65535`).
    pub duration: Option<u16>,
    /// Receiver address (`addr1`, range/enum: `MAC`).
    pub addr1: Option<[u8; 6]>,
    /// Transmitter address (`addr2`, range/enum: `MAC`).
    pub addr2: Option<[u8; 6]>,
    /// BSSID (`bssid`, range/enum: `MAC`).
    pub bssid: Option<[u8; 6]>,
    /// Beacon interval (TU) (`beaconint`, range/enum: `1..65535`).
    pub beaconint: Option<u16>,
    /// Capability information field (`capinfo`, range/enum: `0..65535`).
    pub capinfo: Option<u16>,
    /// SSID information element (`ssid`, range/enum: `0..32`).
    pub ssid: Option<&'a str>,
}

impl<'a> WlanSpec<'a> {
    /// Applies a single parsed `wlan` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("subtype", FieldVal::U64(v)) => {
                self.subtype = Some(u8::try_from(*v).map_err(|_| "subtype out of range")?);
            }
            ("frametype", FieldVal::U64(v)) => {
                self.frametype = Some(u8::try_from(*v).map_err(|_| "frametype out of range")?);
            }
            ("duration", FieldVal::U64(v)) => {
                self.duration = Some(u16::try_from(*v).map_err(|_| "duration out of range")?);
            }
            ("addr1", FieldVal::Mac(v)) => self.addr1 = Some(*v),
            ("addr2", FieldVal::Mac(v)) => self.addr2 = Some(*v),
            ("bssid", FieldVal::Mac(v)) => self.bssid = Some(*v),
            ("beaconint", FieldVal::U64(v)) => {
                self.beaconint = Some(u16::try_from(*v).map_err(|_| "beaconint out of range")?);
            }
            ("capinfo", FieldVal::U64(v)) => {
                self.capinfo = Some(u16::try_from(*v).map_err(|_| "capinfo out of range")?);
            }
            ("ssid", FieldVal::Str(v)) => self.ssid = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
