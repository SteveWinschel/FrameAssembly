//! Ubiquiti Discovery Protocol (UBDP) (`ubdp`) Abstract Syntax Tree definitions.
//!
//! Standard: Ubiquiti Discovery Protocol v1/v2 (UDP 10001). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Ubiquiti Discovery Protocol (UBDP) (`ubdp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UbdpSpec {
    /// UBDP protocol version (`version`, range/enum: `1|2`).
    pub version: Option<u8>,
    /// Discovery command code (`command`, range/enum: `0..255`).
    pub command: Option<u8>,
    /// TLV payload byte length (`size`, range/enum: `0..65535`).
    pub size: Option<u16>,
    /// Device TLV attributes (MAC, IP, firmware, hostname) (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> UbdpSpec {
    /// Applies a single parsed `ubdp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u8::try_from(*v).map_err(|_| "command out of range")?);
            }
            ("size", FieldVal::U64(v)) => {
                self.size = Some(u16::try_from(*v).map_err(|_| "size out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
