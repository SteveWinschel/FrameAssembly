//! D-Bus Wire Protocol (`dbus`) Abstract Syntax Tree definitions.
//!
//! Standard: freedesktop.org D-Bus Specification v0.41. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// D-Bus Wire Protocol (`dbus`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DbusSpec<'a> {
    /// Byte order ('l'=LE, 'B'=BE) (`endian`, range/enum: `l|B`).
    pub endian: Option<&'a str>,
    /// 1=METHOD_CALL, 2=METHOD_RETURN, 3=ERROR, 4=SIGNAL (`msgtype`, range/enum: `1..4`).
    pub msgtype: Option<u8>,
    /// NO_REPLY_EXPECTED/NO_AUTO_START/ALLOW_AUTH (`flags`, range/enum: `0..7`).
    pub flags: Option<u8>,
    /// Major protocol version (1) (`version`, range/enum: `1..1`).
    pub version: Option<u8>,
    /// Body length in bytes (`bodylen`, range/enum: `0..65535`).
    pub bodylen: Option<u32>,
    /// Message serial number (`serial`, range/enum: `1..4294967295`).
    pub serial: Option<u32>,
    /// Header fields array byte length (`fieldslen`, range/enum: `0..65535`).
    pub fieldslen: Option<u32>,
    /// Marshaled D-Bus body bytes (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> DbusSpec<'a> {
    /// Applies a single parsed `dbus` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("endian", FieldVal::Str(v)) => self.endian = Some(*v),
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("bodylen", FieldVal::U64(v)) => {
                self.bodylen = Some(u32::try_from(*v).map_err(|_| "bodylen out of range")?);
            }
            ("serial", FieldVal::U64(v)) => {
                self.serial = Some(u32::try_from(*v).map_err(|_| "serial out of range")?);
            }
            ("fieldslen", FieldVal::U64(v)) => {
                self.fieldslen = Some(u32::try_from(*v).map_err(|_| "fieldslen out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
