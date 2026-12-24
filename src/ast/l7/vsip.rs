//! Video Services over IP (VSIP) (`vsip`) Abstract Syntax Tree definitions.
//!
//! Standard: Verint/VSIP Video Surveillance Protocol (Wireshark packet-vsip.c). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Video Services over IP (VSIP) (`vsip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VsipSpec {
    /// VSIP version byte (`version`, range/enum: `1`).
    pub version: Option<u8>,
    /// Header flags (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// VSIP command type (`msgtype`, range/enum: `0..65535`).
    pub msgtype: Option<u16>,
    /// Payload byte length (`msglen`, range/enum: `0..65535`).
    pub msglen: Option<u16>,
    /// VSIP command parameters (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> VsipSpec {
    /// Applies a single parsed `vsip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u16::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("msglen", FieldVal::U64(v)) => {
                self.msglen = Some(u16::try_from(*v).map_err(|_| "msglen out of range")?);
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
