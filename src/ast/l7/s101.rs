//! S101 (Ember+ Broadcast Control Framing) (`s101`) Abstract Syntax Tree definitions.
//!
//! Standard: Lawo Ember+ S101 Framing. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// S101 (Ember+ Broadcast Control Framing) (`s101`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct S101Spec<'a> {
    /// S101 logical slot byte (`slot`, range/enum: `0..=255`).
    pub slot: Option<u8>,
    /// S101 message type (0x0E Ember) (`msgtype`, range/enum: `ember|u8`).
    pub msgtype: Option<&'a str>,
    /// S101 command (0x00 Data, 0x01 KeepAliveReq, 0x02 KeepAliveRsp) (`cmd`, range/enum: `emberdata|keepalivereq|keepaliversp|u8`).
    pub cmd: Option<&'a str>,
    /// S101 protocol version (`version`, range/enum: `1..=255`).
    pub version: Option<u8>,
    /// EmberData packet flags (0xC0 Single Packet) (`flags`, range/enum: `0..=255`).
    pub flags: Option<u8>,
    /// DTD type (1 = Glow) (`dtd`, range/enum: `1..=255`).
    pub dtd: Option<u8>,
    /// Glow application minor version (`appminor`, range/enum: `0..=255`).
    pub appminor: Option<u8>,
    /// Glow application major version (`appmajor`, range/enum: `0..=255`).
    pub appmajor: Option<u8>,
    /// BER-encoded Glow payload for emberdata (`glow`, range/enum: `0..=1024 bytes`).
    pub glow: Option<Vec<u8>>,
    /// Invert CRC-16/X-25 trailer for negative testing (`badcrc`, range/enum: `true|false`).
    pub badcrc: Option<bool>,
}

impl<'a> S101Spec<'a> {
    /// Applies a single parsed `s101` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("slot", FieldVal::U64(v)) => {
                self.slot = Some(u8::try_from(*v).map_err(|_| "slot out of range")?)
            }
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("cmd", FieldVal::Str(v)) => self.cmd = Some(*v),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("dtd", FieldVal::U64(v)) => {
                self.dtd = Some(u8::try_from(*v).map_err(|_| "dtd out of range")?)
            }
            ("appminor", FieldVal::U64(v)) => {
                self.appminor = Some(u8::try_from(*v).map_err(|_| "appminor out of range")?)
            }
            ("appmajor", FieldVal::U64(v)) => {
                self.appmajor = Some(u8::try_from(*v).map_err(|_| "appmajor out of range")?)
            }
            ("glow", FieldVal::Bytes(v)) => self.glow = Some(v.clone()),
            ("badcrc", FieldVal::Bool(v)) => self.badcrc = Some(*v),
            ("badcrc", FieldVal::Flag) => self.badcrc = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
