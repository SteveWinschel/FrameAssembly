//! 3GPP Nb Interface RTP Multiplex (`nbrtpmux`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 29.414 (Nb Interface Data Transport / RTP Multiplexing). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// 3GPP Nb Interface RTP Multiplex (`nbrtpmux`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NbrtpmuxSpec {
    /// T-bit: compressed RTP header (`compressed`, range/enum: `flag`).
    pub compressed: Option<bool>,
    /// Multiplexed destination port (even/2) (`muxdstport`, range/enum: `0..32767`).
    pub muxdstport: Option<u16>,
    /// Multiplexed source port (even/2) (`muxsrcport`, range/enum: `0..32767`).
    pub muxsrcport: Option<u16>,
    /// R-bit flag (`rbit`, range/enum: `flag`).
    pub rbit: Option<bool>,
    /// Inner RTP packet or compressed payload (`rtpdata`, range/enum: `0..1400 bytes`).
    pub rtpdata: Option<Vec<u8>>,
}

impl<'a> NbrtpmuxSpec {
    /// Applies a single parsed `nbrtpmux` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("compressed", FieldVal::Bool(v)) => self.compressed = Some(*v),
            ("compressed", FieldVal::Flag) => self.compressed = Some(true),
            ("muxdstport", FieldVal::U64(v)) => {
                self.muxdstport = Some(u16::try_from(*v).map_err(|_| "muxdstport out of range")?);
            }
            ("muxsrcport", FieldVal::U64(v)) => {
                self.muxsrcport = Some(u16::try_from(*v).map_err(|_| "muxsrcport out of range")?);
            }
            ("rbit", FieldVal::Bool(v)) => self.rbit = Some(*v),
            ("rbit", FieldVal::Flag) => self.rbit = Some(true),
            ("rtpdata", FieldVal::Bytes(v)) => self.rtpdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
