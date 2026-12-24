//! GSM Radiotap UDP Encapsulation (`gsmtap`) Abstract Syntax Tree definitions.
//!
//! Standard: Osmocom GSMTAP v2. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// GSM Radiotap UDP Encapsulation (`gsmtap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GsmtapSpec {
    /// GSMTAP header version (default 2) (`version`, range/enum: `2..3`).
    pub version: Option<u8>,
    /// Header length in 32-bit words (`hdrlen`, range/enum: `4..15`).
    pub hdrlen: Option<u8>,
    /// Payload type (1=Um, 2=Abis, 4=SIM, 12=UMTS RRC, 13=LTE RRC) (`taptype`, range/enum: `0..255`).
    pub taptype: Option<u8>,
    /// TDMA timeslot number (`timeslot`, range/enum: `0..7`).
    pub timeslot: Option<u8>,
    /// ARFCN channel number (bit 14=uplink, bit 15=PCS) (`arfcn`, range/enum: `0..65535`).
    pub arfcn: Option<u16>,
    /// Set ARFCN uplink flag bit (0x4000) (`uplink`, range/enum: `bool`).
    pub uplink: bool,
    /// Received signal level in dBm (`signaldbm`, range/enum: `-128..127`).
    pub signaldbm: Option<i8>,
    /// Signal-to-noise ratio in dB (`snr`, range/enum: `-128..127`).
    pub snr: Option<i8>,
    /// GSM TDMA frame number (`framenum`, range/enum: `0..4294967295`).
    pub framenum: Option<u32>,
    /// Channel subtype (e.g. 1=BCCH, 2=CCCH, 8=SDCCH/8) (`subtype`, range/enum: `0..255`).
    pub subtype: Option<u8>,
    /// Antenna number (`antenna`, range/enum: `0..255`).
    pub antenna: Option<u8>,
    /// Sub-slot identifier (`subslot`, range/enum: `0..255`).
    pub subslot: Option<u8>,
}

impl<'a> GsmtapSpec {
    /// Applies a single parsed `gsmtap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?)
            }
            ("taptype", FieldVal::U64(v)) => {
                self.taptype = Some(u8::try_from(*v).map_err(|_| "taptype out of range")?)
            }
            ("timeslot", FieldVal::U64(v)) => {
                self.timeslot = Some(u8::try_from(*v).map_err(|_| "timeslot out of range")?)
            }
            ("arfcn", FieldVal::U64(v)) => {
                self.arfcn = Some(u16::try_from(*v).map_err(|_| "arfcn out of range")?)
            }
            ("uplink", FieldVal::Flag) => self.uplink = true,
            ("signaldbm", FieldVal::I64(v)) => {
                self.signaldbm = Some(i8::try_from(*v).map_err(|_| "signaldbm out of range")?)
            }
            ("snr", FieldVal::I64(v)) => {
                self.snr = Some(i8::try_from(*v).map_err(|_| "snr out of range")?)
            }
            ("framenum", FieldVal::U64(v)) => {
                self.framenum = Some(u32::try_from(*v).map_err(|_| "framenum out of range")?)
            }
            ("subtype", FieldVal::U64(v)) => {
                self.subtype = Some(u8::try_from(*v).map_err(|_| "subtype out of range")?)
            }
            ("antenna", FieldVal::U64(v)) => {
                self.antenna = Some(u8::try_from(*v).map_err(|_| "antenna out of range")?)
            }
            ("subslot", FieldVal::U64(v)) => {
                self.subslot = Some(u8::try_from(*v).map_err(|_| "subslot out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
