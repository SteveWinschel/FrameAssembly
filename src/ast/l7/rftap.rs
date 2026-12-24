//! RFtap Radio Metadata Encapsulation (`rftap`) Abstract Syntax Tree definitions.
//!
//! Standard: RFtap Protocol Specification (rftap.github.io). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// RFtap Radio Metadata Encapsulation (`rftap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RftapSpec<'a> {
    /// RFtap magic signature (`magic`, range/enum: `4 ASCII bytes`).
    pub magic: Option<&'a str>,
    /// Header length in 32-bit words (`hdrlen`, range/enum: `2..255`).
    pub hdrlen: Option<u16>,
    /// Optional-fields presence bitmask (`flags`, range/enum: `0..65535`).
    pub flags: Option<u16>,
    /// PCAP data link type (1=DLT_EN10MB) (`dlt`, range/enum: `0..4294967295`).
    pub dlt: Option<u32>,
    /// Optional center frequency (Hz) (`freq`, range/enum: `0..u64max`).
    pub freq: Option<u64>,
    /// Optional nominal frequency (Hz) (`nomfreq`, range/enum: `0..u64max`).
    pub nomfreq: Option<u64>,
    /// Optional frequency offset (Hz) (`freqofs`, range/enum: `i64`).
    pub freqofs: Option<i64>,
    /// Optional signal power (`power`, range/enum: `dBm`).
    pub power: Option<u32>,
    /// Optional noise floor (`noise`, range/enum: `dBm`).
    pub noise: Option<u32>,
    /// Optional signal-to-noise ratio (`snr`, range/enum: `dB`).
    pub snr: Option<u32>,
    /// Encapsulated link-layer frame (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> RftapSpec<'a> {
    /// Applies a single parsed `rftap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Str(v)) => self.magic = Some(*v),
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u16::try_from(*v).map_err(|_| "hdrlen out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u16::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("dlt", FieldVal::U64(v)) => {
                self.dlt = Some(u32::try_from(*v).map_err(|_| "dlt out of range")?);
            }
            ("freq", FieldVal::U64(v)) => self.freq = Some(*v),
            ("nomfreq", FieldVal::U64(v)) => self.nomfreq = Some(*v),
            ("freqofs", FieldVal::I64(v)) => self.freqofs = Some(*v),
            ("power", FieldVal::U64(v)) => {
                self.power = Some(u32::try_from(*v).map_err(|_| "power out of range")?);
            }
            ("noise", FieldVal::U64(v)) => {
                self.noise = Some(u32::try_from(*v).map_err(|_| "noise out of range")?);
            }
            ("snr", FieldVal::U64(v)) => {
                self.snr = Some(u32::try_from(*v).map_err(|_| "snr out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
