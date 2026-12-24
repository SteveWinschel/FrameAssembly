//! VB-Audio VBAN Audio-over-IP (`vban`) Abstract Syntax Tree definitions.
//!
//! Standard: VB-Audio VBAN Protocol Spec (<https://vb-audio.com/Services/support.htm#VBAN>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// VB-Audio VBAN Audio-over-IP (`vban`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VbanSpec<'a> {
    /// 4-byte ASCII magic 'VBAN' (`magic`, range/enum: `VBAN`).
    pub magic: Option<&'a str>,
    /// 0=Audio, 1=Serial, 2=Text, 3=Service (`subproto`, range/enum: `0..=3`).
    pub subproto: Option<u8>,
    /// Sample rate table index (3=48kHz) (`srindex`, range/enum: `0..=20`).
    pub srindex: Option<u8>,
    /// Samples per frame minus 1 (`nbsamples`, range/enum: `0..=255`).
    pub nbsamples: Option<u8>,
    /// Channels minus 1 (1=stereo) (`nbchannels`, range/enum: `0..=255`).
    pub nbchannels: Option<u8>,
    /// Sample format (1=INT16) (`datafmt`, range/enum: `0..=7`).
    pub datafmt: Option<u8>,
    /// Codec ID (0=PCM) (`codec`, range/enum: `0..=15`).
    pub codec: Option<u8>,
    /// 16-byte NUL-padded stream name (`streamname`, range/enum: `0..16 bytes`).
    pub streamname: Option<&'a str>,
    /// Frame sequence counter LE (`framecounter`, range/enum: `0..2^32-1`).
    pub framecounter: Option<u32>,
    /// Audio sample bytes (`audiodata`, range/enum: `0..1400 bytes`).
    pub audiodata: Option<Vec<u8>>,
}

impl<'a> VbanSpec<'a> {
    /// Applies a single parsed `vban` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Str(v)) => self.magic = Some(*v),
            ("subproto", FieldVal::U64(v)) => {
                self.subproto = Some(u8::try_from(*v).map_err(|_| "subproto out of range")?);
            }
            ("srindex", FieldVal::U64(v)) => {
                self.srindex = Some(u8::try_from(*v).map_err(|_| "srindex out of range")?);
            }
            ("nbsamples", FieldVal::U64(v)) => {
                self.nbsamples = Some(u8::try_from(*v).map_err(|_| "nbsamples out of range")?);
            }
            ("nbchannels", FieldVal::U64(v)) => {
                self.nbchannels = Some(u8::try_from(*v).map_err(|_| "nbchannels out of range")?);
            }
            ("datafmt", FieldVal::U64(v)) => {
                self.datafmt = Some(u8::try_from(*v).map_err(|_| "datafmt out of range")?);
            }
            ("codec", FieldVal::U64(v)) => {
                self.codec = Some(u8::try_from(*v).map_err(|_| "codec out of range")?);
            }
            ("streamname", FieldVal::Str(v)) => self.streamname = Some(*v),
            ("framecounter", FieldVal::U64(v)) => {
                self.framecounter =
                    Some(u32::try_from(*v).map_err(|_| "framecounter out of range")?);
            }
            ("audiodata", FieldVal::Bytes(v)) => self.audiodata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
