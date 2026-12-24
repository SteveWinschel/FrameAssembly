//! ASAM MCD-1 XCP on Ethernet v1.4 (`xcp`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ASAM MCD-1 XCP on Ethernet v1.4 (`xcp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XcpSpec {
    /// Packet counter (LE `u16`, default `0`).
    pub counter: Option<u16>,
    /// XCP PID/command byte (default `0xFF` CONNECT).
    pub cmd: Option<u8>,
    /// CONNECT mode byte (default `0x00`).
    pub mode: Option<u8>,
    /// Optional trailing CTO/DTO payload bytes.
    pub data: Option<Vec<u8>>,
}

impl<'a> XcpSpec {
    /// Applies a single parsed `xcp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("counter", FieldVal::U64(v)) => {
                self.counter = Some(u16::try_from(*v).map_err(|_| "counter out of range")?)
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?)
            }
            ("mode", FieldVal::U64(v)) => {
                self.mode = Some(u8::try_from(*v).map_err(|_| "mode out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
