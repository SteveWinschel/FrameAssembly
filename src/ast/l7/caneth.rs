//! Controller Area Network over Ethernet (`caneth`) Abstract Syntax Tree definitions.
//!
//! Standard: CANETH / ISO 11898 CAN-over-UDP Tunnel (UDP 11898). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Controller Area Network over Ethernet (`caneth`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CanethSpec<'a> {
    /// Fixed 8-byte ASCII magic signature (`magic`, range/enum: `8B`).
    pub magic: Option<&'a str>,
    /// CANETH header version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Packed CAN frame count (`frames`, range/enum: `0..16`).
    pub frames: Option<u8>,
    /// Header options word (`options`, range/enum: `0..65535`).
    pub options: Option<u16>,
    /// Packed CAN frame records (`data`, range/enum: `0..1400B`).
    pub data: Option<Vec<u8>>,
}

impl<'a> CanethSpec<'a> {
    /// Applies a single parsed `caneth` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Str(v)) => self.magic = Some(*v),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("frames", FieldVal::U64(v)) => {
                self.frames = Some(u8::try_from(*v).map_err(|_| "frames out of range")?);
            }
            ("options", FieldVal::U64(v)) => {
                self.options = Some(u16::try_from(*v).map_err(|_| "options out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
