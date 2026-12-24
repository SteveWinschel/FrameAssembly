//! Java Debug Wire Protocol (`jdwp`) Abstract Syntax Tree definitions.
//!
//! Standard: Oracle JDWP Spec. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Java Debug Wire Protocol (`jdwp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JdwpSpec {
    /// Emit 14-byte ASCII 'JDWP-Handshake' (`handshake`, range/enum: `bool`).
    pub handshake: bool,
    /// Emit 11-byte+ JDWP command packet (`cmdpkt`, range/enum: `bool`).
    pub cmdpkt: bool,
    /// Emit 11-byte+ JDWP reply packet (`replypkt`, range/enum: `bool`).
    pub replypkt: bool,
    /// Packet ID (`id`, range/enum: `0..4294967295`).
    pub id: Option<u32>,
    /// Command Set (1=VirtualMachine, 2=ReferenceType, etc.) (`cmdset`, range/enum: `0..255`).
    pub cmdset: Option<u8>,
    /// Command ID (1=Version, 2=ClassesBySignature, etc.) (`cmd`, range/enum: `0..255`).
    pub cmd: Option<u8>,
    /// Reply error code (0=NONE) (`errcode`, range/enum: `0..65535`).
    pub errcode: Option<u16>,
    /// Optional command/reply data bytes (`data`, range/enum: `hex bytes`).
    pub data: Option<Vec<u8>>,
    /// Flags byte (0x80=reply) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// Shorthand for VirtualMachine.Version (1,1) (`versioncmd`, range/enum: `bool`).
    pub versioncmd: bool,
}

impl<'a> JdwpSpec {
    /// Applies a single parsed `jdwp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("handshake", FieldVal::Flag) => self.handshake = true,
            ("cmdpkt", FieldVal::Flag) => self.cmdpkt = true,
            ("replypkt", FieldVal::Flag) => self.replypkt = true,
            ("id", FieldVal::U64(v)) => {
                self.id = Some(u32::try_from(*v).map_err(|_| "id out of range")?)
            }
            ("cmdset", FieldVal::U64(v)) => {
                self.cmdset = Some(u8::try_from(*v).map_err(|_| "cmdset out of range")?)
            }
            ("cmd", FieldVal::U64(v)) => {
                self.cmd = Some(u8::try_from(*v).map_err(|_| "cmd out of range")?)
            }
            ("errcode", FieldVal::U64(v)) => {
                self.errcode = Some(u16::try_from(*v).map_err(|_| "errcode out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("versioncmd", FieldVal::Flag) => self.versioncmd = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
