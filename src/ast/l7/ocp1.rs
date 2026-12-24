//! Open Control Protocol (OCP.1 / AES70) (`ocp1`) Abstract Syntax Tree definitions.
//!
//! Standard: AES70-3 (OCP.1). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Open Control Protocol (OCP.1 / AES70) (`ocp1`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ocp1Spec<'a> {
    /// OCP.1 sync byte (default 0x3B) (`syncval`, range/enum: `0..=255`).
    pub syncval: Option<u8>,
    /// OCP.1 protocol version (`version`, range/enum: `1..=65535`).
    pub version: Option<u16>,
    /// PDU type byte (default 4 Keep-Alive) (`msgtype`, range/enum: `cmdnoresp|cmdresp|notification|response|keepalive|u8`).
    pub msgtype: Option<&'a str>,
    /// Number of messages bundled in PDU (`msgcount`, range/enum: `0..=65535`).
    pub msgcount: Option<u16>,
    /// Keep-alive heartbeat seconds (when 2-byte heartbeat) (`heartbeat`, range/enum: `0..=65535`).
    pub heartbeat: Option<u16>,
    /// Optional 4-byte heartbeat milliseconds (when &gt;0) (`heartbeatms`, range/enum: `0..=4294967295`).
    pub heartbeatms: Option<u32>,
    /// Target OCA object number (ONo) (`targetono`, range/enum: `0..=4294967295`).
    pub targetono: Option<u32>,
    /// Method tree level (`methodlevel`, range/enum: `0..=65535`).
    pub methodlevel: Option<u16>,
    /// Method index (`methodidx`, range/enum: `0..=65535`).
    pub methodidx: Option<u16>,
    /// Custom OCA method/parameter payload bytes (`data`, range/enum: `0..=1024 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> Ocp1Spec<'a> {
    /// Applies a single parsed `ocp1` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("syncval", FieldVal::U64(v)) => {
                self.syncval = Some(u8::try_from(*v).map_err(|_| "syncval out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("msgcount", FieldVal::U64(v)) => {
                self.msgcount = Some(u16::try_from(*v).map_err(|_| "msgcount out of range")?)
            }
            ("heartbeat", FieldVal::U64(v)) => {
                self.heartbeat = Some(u16::try_from(*v).map_err(|_| "heartbeat out of range")?)
            }
            ("heartbeatms", FieldVal::U64(v)) => {
                self.heartbeatms = Some(u32::try_from(*v).map_err(|_| "heartbeatms out of range")?)
            }
            ("targetono", FieldVal::U64(v)) => {
                self.targetono = Some(u32::try_from(*v).map_err(|_| "targetono out of range")?)
            }
            ("methodlevel", FieldVal::U64(v)) => {
                self.methodlevel = Some(u16::try_from(*v).map_err(|_| "methodlevel out of range")?)
            }
            ("methodidx", FieldVal::U64(v)) => {
                self.methodidx = Some(u16::try_from(*v).map_err(|_| "methodidx out of range")?)
            }
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
