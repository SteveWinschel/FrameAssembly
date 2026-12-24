//! ITU-T H.283 Logical Channel Transport (`lct`) Abstract Syntax Tree definitions.
//!
//! Standard: ITU-T Recommendation H.283 (LCT over UDP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// ITU-T H.283 Logical Channel Transport (`lct`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LctSpec {
    /// LCT header version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Header length in 32-bit words (`hdrlen`, range/enum: `0..255`).
    pub hdrlen: Option<u8>,
    /// Control flags (`flags`, range/enum: `0..65535`).
    pub flags: Option<u16>,
    /// Timestamp word (`ts`, range/enum: `0..4294967295`).
    pub ts: Option<u32>,
    /// Sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
}

impl<'a> LctSpec {
    /// Applies a single parsed `lct` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u16::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("ts", FieldVal::U64(v)) => {
                self.ts = Some(u32::try_from(*v).map_err(|_| "ts out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
