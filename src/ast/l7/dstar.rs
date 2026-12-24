//! D-STAR DSVT Voice/Data Stream (`dstar`) Abstract Syntax Tree definitions.
//!
//! Standard: DExtra / DSVT Amateur Radio Spec (<https://www.dstarinfo.com/>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// D-STAR DSVT Voice/Data Stream (`dstar`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DstarSpec<'a> {
    /// 4-byte ASCII magic 'DSVT' (`magic`, range/enum: `DSVT`).
    pub magic: Option<&'a str>,
    /// 0x10=Header, 0x20=Voice/Data (`config`, range/enum: `0x10|0x20`).
    pub config: Option<u8>,
    /// Stream ID (`streamid`, range/enum: `0..=65535`).
    pub streamid: Option<u16>,
    /// Packet index (0x80=header, 0..20=voice) (`pktid`, range/enum: `0..=255`).
    pub pktid: Option<u8>,
    /// RPT2 callsign (`rptr2`, range/enum: `8 bytes`).
    pub rptr2: Option<&'a str>,
    /// RPT1 callsign (`rptr1`, range/enum: `8 bytes`).
    pub rptr1: Option<&'a str>,
    /// URCALL (`yourcall`, range/enum: `8 bytes`).
    pub yourcall: Option<&'a str>,
    /// MYCALL (`mycall`, range/enum: `8 bytes`).
    pub mycall: Option<&'a str>,
    /// 4-char suffix (`suffix`, range/enum: `4 bytes`).
    pub suffix: Option<&'a str>,
}

impl<'a> DstarSpec<'a> {
    /// Applies a single parsed `dstar` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Str(v)) => self.magic = Some(*v),
            ("config", FieldVal::U64(v)) => {
                self.config = Some(u8::try_from(*v).map_err(|_| "config out of range")?);
            }
            ("streamid", FieldVal::U64(v)) => {
                self.streamid = Some(u16::try_from(*v).map_err(|_| "streamid out of range")?);
            }
            ("pktid", FieldVal::U64(v)) => {
                self.pktid = Some(u8::try_from(*v).map_err(|_| "pktid out of range")?);
            }
            ("rptr2", FieldVal::Str(v)) => self.rptr2 = Some(*v),
            ("rptr1", FieldVal::Str(v)) => self.rptr1 = Some(*v),
            ("yourcall", FieldVal::Str(v)) => self.yourcall = Some(*v),
            ("mycall", FieldVal::Str(v)) => self.mycall = Some(*v),
            ("suffix", FieldVal::Str(v)) => self.suffix = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
