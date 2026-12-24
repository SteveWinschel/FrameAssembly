//! Network Voice Protocol II (NVP-II) (`nvp2`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 741 (IANA 11). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Network Voice Protocol II (NVP-II) (`nvp2`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Nvp2Spec {
    /// NVP-II control/data command byte (`cmd`, range/enum: `0..255`).
    pub cmd: Option<u8>,
    /// Subcommand or talker ID (`subcmd`, range/enum: `0..255`).
    pub subcmd: Option<u8>,
    /// Packet length (`pktlen`, range/enum: `4..65535`).
    pub pktlen: Option<u16>,
    /// Encoded voice/control bytes (`samples`, range/enum: `bytes`).
    pub samples: Option<Vec<u8>>,
}

impl<'a> Nvp2Spec {
    /// Applies a single parsed `nvp2` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?);
            }
            ("subcmd", FieldVal::U64(v)) => {
                self.subcmd = Some(u8::try_from(*v).map_err(|_| "subcmd out of range")?);
            }
            ("pktlen", FieldVal::U64(v)) => {
                self.pktlen = Some(u16::try_from(*v).map_err(|_| "pktlen out of range")?);
            }
            ("samples", FieldVal::Bytes(v)) => self.samples = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
