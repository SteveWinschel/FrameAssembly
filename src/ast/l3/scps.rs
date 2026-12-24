//! Space Communications Protocol Standards NP (SCPS-NP) (`scps`) Abstract Syntax Tree definitions.
//!
//! Standard: CCSDS 713.0-B-1 / ISO 15891 (IANA 105). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Space Communications Protocol Standards NP (SCPS-NP) (`scps`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScpsSpec {
    /// Version/Protocol ID (6=SCPS-NP) (`vpi`, range/enum: `0..15`).
    pub vpi: Option<u8>,
    /// 13-bit packet length in octets (`plen`, range/enum: `3..8191`).
    pub plen: Option<u16>,
    /// Transport protocol ID (6=SCPS-TP/TCP) (`tpid`, range/enum: `0..255`).
    pub tpid: Option<u8>,
    /// Address/hop/timestamp control bitmap (`control`, range/enum: `0..255`).
    pub control: Option<u8>,
    /// Basic QoS precedence byte (`bqos`, range/enum: `0..255`).
    pub bqos: Option<u8>,
}

impl<'a> ScpsSpec {
    /// Applies a single parsed `scps` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("vpi", FieldVal::U64(v)) => {
                self.vpi = Some(u8::try_from(*v).map_err(|_| "vpi out of range")?);
            }
            ("plen", FieldVal::U64(v)) => {
                self.plen = Some(u16::try_from(*v).map_err(|_| "plen out of range")?);
            }
            ("tpid", FieldVal::U64(v)) => {
                self.tpid = Some(u8::try_from(*v).map_err(|_| "tpid out of range")?);
            }
            ("control", FieldVal::U64(v)) => {
                self.control = Some(u8::try_from(*v).map_err(|_| "control out of range")?);
            }
            ("bqos", FieldVal::U64(v)) => {
                self.bqos = Some(u8::try_from(*v).map_err(|_| "bqos out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
