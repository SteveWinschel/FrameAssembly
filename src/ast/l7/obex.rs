//! OBEX (Object Exchange) over TCP/IP (`obex`) Abstract Syntax Tree definitions.
//!
//! Standard: IrDA / Bluetooth SIG OBEX 1.5 (TCP/UDP 650). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// OBEX (Object Exchange) over TCP/IP (`obex`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ObexSpec {
    /// OBEX opcode (0x80=CONNECT w/ final bit) (`opcode`, range/enum: `0..255`).
    pub opcode: Option<u8>,
    /// Total OBEX packet length (`pktlen`, range/enum: `3..65535`).
    pub pktlen: Option<u16>,
    /// OBEX version (0x10=1.0) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// CONNECT flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Maximum packet length (`maxpkt`, range/enum: `255..65535`).
    pub maxpkt: Option<u16>,
    /// OBEX headers (Name, Type, Body, etc.) (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> ObexSpec {
    /// Applies a single parsed `obex` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("pktlen", FieldVal::U64(v)) => {
                self.pktlen = Some(u16::try_from(*v).map_err(|_| "pktlen out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("maxpkt", FieldVal::U64(v)) => {
                self.maxpkt = Some(u16::try_from(*v).map_err(|_| "maxpkt out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
