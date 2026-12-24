//! MMDVM Homebrew DMR Protocol (`dmrd`) Abstract Syntax Tree definitions.
//!
//! Standard: MMDVM Homebrew Repeater Protocol (<https://github.com/g4klx/MMDVMHost>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// MMDVM Homebrew DMR Protocol (`dmrd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DmrdSpec<'a> {
    /// 4-byte ASCII magic 'DMRD' (`magic`, range/enum: `DMRD`).
    pub magic: Option<&'a str>,
    /// Sequence number (`seqno`, range/enum: `0..=255`).
    pub seqno: Option<u8>,
    /// 24-bit DMR source radio ID (`srcid`, range/enum: `0..=16777215`).
    pub srcid: Option<u32>,
    /// 24-bit DMR talkgroup/destination ID (`dstid`, range/enum: `0..=16777215`).
    pub dstid: Option<u32>,
    /// Repeater ID (`rptrid`, range/enum: `0..2^32-1`).
    pub rptrid: Option<u32>,
    /// Slot/call-type/frame-type bitfield (`bits`, range/enum: `0..=255`).
    pub bits: Option<u8>,
    /// Stream ID (`streamid`, range/enum: `0..2^32-1`).
    pub streamid: Option<u32>,
    /// Bit error rate (`ber`, range/enum: `0..=255`).
    pub ber: Option<u8>,
    /// RSSI (`rssi`, range/enum: `0..=255`).
    pub rssi: Option<u8>,
}

impl<'a> DmrdSpec<'a> {
    /// Applies a single parsed `dmrd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Str(v)) => self.magic = Some(*v),
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u8::try_from(*v).map_err(|_| "seqno out of range")?);
            }
            ("srcid", FieldVal::U64(v)) => {
                self.srcid = Some(u32::try_from(*v).map_err(|_| "srcid out of range")?);
            }
            ("dstid", FieldVal::U64(v)) => {
                self.dstid = Some(u32::try_from(*v).map_err(|_| "dstid out of range")?);
            }
            ("rptrid", FieldVal::U64(v)) => {
                self.rptrid = Some(u32::try_from(*v).map_err(|_| "rptrid out of range")?);
            }
            ("bits", FieldVal::U64(v)) => {
                self.bits = Some(u8::try_from(*v).map_err(|_| "bits out of range")?);
            }
            ("streamid", FieldVal::U64(v)) => {
                self.streamid = Some(u32::try_from(*v).map_err(|_| "streamid out of range")?);
            }
            ("ber", FieldVal::U64(v)) => {
                self.ber = Some(u8::try_from(*v).map_err(|_| "ber out of range")?);
            }
            ("rssi", FieldVal::U64(v)) => {
                self.rssi = Some(u8::try_from(*v).map_err(|_| "rssi out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
