//! M17 Amateur Radio Digital Voice (`m17`) Abstract Syntax Tree definitions.
//!
//! Standard: M17 Protocol Specification v1.0 (<https://spec.m17project.org/>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// M17 Amateur Radio Digital Voice (`m17`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct M17Spec<'a> {
    /// 4-byte ASCII magic 'M17 ' (`magic`, range/enum: `M17`).
    pub magic: Option<&'a str>,
    /// Stream identifier (`streamid`, range/enum: `0..=65535`).
    pub streamid: Option<u16>,
    /// Encoded DST callsign (`lichdst`, range/enum: `6 bytes`).
    pub lichdst: Option<Vec<u8>>,
    /// Encoded SRC callsign (`lichsrc`, range/enum: `6 bytes`).
    pub lichsrc: Option<Vec<u8>>,
    /// LICH TYPE field (`typefield`, range/enum: `0..=65535`).
    pub typefield: Option<u16>,
    /// Frame counter (MSB=EOS) (`framenum`, range/enum: `0..=65535`).
    pub framenum: Option<u16>,
    /// Codec2 voice payload (`audio`, range/enum: `16 bytes`).
    pub audio: Option<Vec<u8>>,
}

impl<'a> M17Spec<'a> {
    /// Applies a single parsed `m17` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Str(v)) => self.magic = Some(*v),
            ("streamid", FieldVal::U64(v)) => {
                self.streamid = Some(u16::try_from(*v).map_err(|_| "streamid out of range")?);
            }
            ("lichdst", FieldVal::Bytes(v)) => self.lichdst = Some(v.clone()),
            ("lichsrc", FieldVal::Bytes(v)) => self.lichsrc = Some(v.clone()),
            ("typefield", FieldVal::U64(v)) => {
                self.typefield = Some(u16::try_from(*v).map_err(|_| "typefield out of range")?);
            }
            ("framenum", FieldVal::U64(v)) => {
                self.framenum = Some(u16::try_from(*v).map_err(|_| "framenum out of range")?);
            }
            ("audio", FieldVal::Bytes(v)) => self.audio = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
