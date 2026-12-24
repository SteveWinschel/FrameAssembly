//! ZigBee Smart Energy / SCoP Transport (`scop`) Abstract Syntax Tree definitions.
//!
//! Standard: ZigBee SCoP (Smart Control Protocol, UDP/TCP 17755-17756, Wireshark packet-scop.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// ZigBee Smart Energy / SCoP Transport (`scop`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScopSpec {
    /// SCoP transport flags (`xport`, range/enum: `0..255`).
    pub xport: Option<u8>,
    /// SCoP header version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// SCoP payload length (`length`, range/enum: `0..65535`).
    pub length: Option<u16>,
    /// SCoP service identifier (`service`, range/enum: `0..65535`).
    pub service: Option<u16>,
    /// SCoP message type (`type`, range/enum: `0..255`).
    pub r#type: Option<u8>,
    /// SCoP status code (`status`, range/enum: `0..255`).
    pub status: Option<u8>,
}

impl<'a> ScopSpec {
    /// Applies a single parsed `scop` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("xport", FieldVal::U64(v)) => {
                self.xport = Some(u8::try_from(*v).map_err(|_| "xport out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u16::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("service", FieldVal::U64(v)) => {
                self.service = Some(u16::try_from(*v).map_err(|_| "service out of range")?);
            }
            ("type", FieldVal::U64(v)) => {
                self.r#type = Some(u8::try_from(*v).map_err(|_| "type out of range")?);
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u8::try_from(*v).map_err(|_| "status out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
