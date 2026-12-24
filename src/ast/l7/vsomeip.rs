//! COVESA vSomeIP Internal Routing IPC (`vsomeip`) Abstract Syntax Tree definitions.
//!
//! Standard: COVESA vSomeIP Routing Protocol (github.com/COVESA/vsomeip). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// COVESA vSomeIP Internal Routing IPC (`vsomeip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VsomeipSpec {
    /// vSomeIP frame start cookie (`magicstart`, range/enum: `0x67376d07`).
    pub magicstart: Option<u32>,
    /// vSomeIP routing command (0=ASSIGN_CLIENT) (`command`, range/enum: `0..31`).
    pub command: Option<u8>,
    /// Routing protocol version (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// vSomeIP client ID (`client`, range/enum: `0..65535`).
    pub client: Option<u16>,
    /// Payload byte size (`size`, range/enum: `0..65535`).
    pub size: Option<u32>,
    /// vSomeIP frame end cookie (`magicend`, range/enum: `0x076d3767`).
    pub magicend: Option<u32>,
    /// Command body (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> VsomeipSpec {
    /// Applies a single parsed `vsomeip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magicstart", FieldVal::U64(v)) => {
                self.magicstart = Some(u32::try_from(*v).map_err(|_| "magicstart out of range")?);
            }
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u8::try_from(*v).map_err(|_| "command out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("client", FieldVal::U64(v)) => {
                self.client = Some(u16::try_from(*v).map_err(|_| "client out of range")?);
            }
            ("size", FieldVal::U64(v)) => {
                self.size = Some(u32::try_from(*v).map_err(|_| "size out of range")?);
            }
            ("magicend", FieldVal::U64(v)) => {
                self.magicend = Some(u32::try_from(*v).map_err(|_| "magicend out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
