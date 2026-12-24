//! Multiplexing Protocol (IEN 90 MUX) (`mux`) Abstract Syntax Tree definitions.
//!
//! Standard: IEN 90 (IANA 18). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Multiplexing Protocol (IEN 90 MUX) (`mux`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MuxSpec {
    /// Demultiplexed upper-layer IP protocol number (`proto`, range/enum: `0..255`).
    pub proto: Option<u8>,
    /// MUX control flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Sub-packet length in octets (`datalen`, range/enum: `0..65535`).
    pub datalen: Option<u16>,
}

impl<'a> MuxSpec {
    /// Applies a single parsed `mux` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("proto", FieldVal::U64(v)) => {
                self.proto = Some(u8::try_from(*v).map_err(|_| "proto out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u16::try_from(*v).map_err(|_| "datalen out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
