//! TURN ChannelData Framing (RFC 8656) (`turnchannel`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5766 / RFC 8656 Section 12.4 (TURN ChannelData). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// TURN ChannelData Framing (RFC 8656) (`turnchannel`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TurnchannelSpec {
    /// TURN allocated channel number (`channel`, range/enum: `0x4000..0x7fff`).
    pub channel: Option<u16>,
    /// Channel data length (`length`, range/enum: `0..65535`).
    pub length: Option<u16>,
    /// Relayed peer data payload (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> TurnchannelSpec {
    /// Applies a single parsed `turnchannel` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("channel", FieldVal::U64(v)) => {
                self.channel = Some(u16::try_from(*v).map_err(|_| "channel out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
