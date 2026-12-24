//! Stateless Transport Tunneling (STT) (`stt`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-davie-stt-08 (IANA TCP 7471). Layer: `L3` (`L3Tcp`).

use crate::ast::field_bag::FieldVal;

/// Stateless Transport Tunneling (STT) (`stt`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SttSpec {
    /// STT version (0) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Flags (CSUM_VERIFIED, CSUM_PARTIAL, IP_VERSION, TCP_PAYLOAD) (`sttflags`, range/enum: `0..255`).
    pub sttflags: Option<u8>,
    /// Inner L4 header byte offset (`l4offset`, range/enum: `0..65535`).
    pub l4offset: Option<u16>,
    /// Inner MSS (`sttmss`, range/enum: `0..65535`).
    pub sttmss: Option<u16>,
    /// Inner VLAN ID (`sttvlan`, range/enum: `0..4095`).
    pub sttvlan: Option<u16>,
    /// Inner VLAN PCP (`sttpcp`, range/enum: `0..7`).
    pub sttpcp: Option<u8>,
    /// 64-bit tenant Context ID (`contextid`, range/enum: `0..18446744073709551615`).
    pub contextid: Option<u64>,
}

impl<'a> SttSpec {
    /// Applies a single parsed `stt` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("sttflags", FieldVal::U64(v)) => {
                self.sttflags = Some(u8::try_from(*v).map_err(|_| "sttflags out of range")?);
            }
            ("l4offset", FieldVal::U64(v)) => {
                self.l4offset = Some(u16::try_from(*v).map_err(|_| "l4offset out of range")?);
            }
            ("sttmss", FieldVal::U64(v)) => {
                self.sttmss = Some(u16::try_from(*v).map_err(|_| "sttmss out of range")?);
            }
            ("sttvlan", FieldVal::U64(v)) => {
                self.sttvlan = Some(u16::try_from(*v).map_err(|_| "sttvlan out of range")?);
            }
            ("sttpcp", FieldVal::U64(v)) => {
                self.sttpcp = Some(u8::try_from(*v).map_err(|_| "sttpcp out of range")?);
            }
            ("contextid", FieldVal::U64(v)) => self.contextid = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
