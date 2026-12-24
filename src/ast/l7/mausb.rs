//! Media Agnostic USB (MA-USB) (`mausb`) Abstract Syntax Tree definitions.
//!
//! Standard: USB-IF Media Agnostic USB (MA-USB) Specification v1.0. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Media Agnostic USB (MA-USB) (`mausb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MausbSpec {
    /// MA-USB header version (`version`, range/enum: `0..15`).
    pub version: Option<u8>,
    /// Flags nibble (Host, Retry, Timestamp) (`flags`, range/enum: `0..15`).
    pub flags: Option<u8>,
    /// MA-USB packet type (Mgmt, Transfer, Control) (`msgtype`, range/enum: `0..255`).
    pub msgtype: Option<u8>,
    /// Device handle (`devhandle`, range/enum: `0..65535`).
    pub devhandle: Option<u16>,
    /// Endpoint handle (`ephandle`, range/enum: `0..65535`).
    pub ephandle: Option<u16>,
    /// MA device address (`devaddr`, range/enum: `0..255`).
    pub devaddr: Option<u8>,
    /// Service Set ID (`ssid`, range/enum: `0..255`).
    pub ssid: Option<u8>,
    /// Packet status code (`status`, range/enum: `0..255`).
    pub status: Option<u8>,
    /// Management request token (`token`, range/enum: `0..65535`).
    pub token: Option<u16>,
    /// 24-bit transfer sequence number (`seqnum`, range/enum: `0..16777215`).
    pub seqnum: Option<u32>,
    /// Transfer request ID (`reqid`, range/enum: `0..255`).
    pub reqid: Option<u8>,
}

impl<'a> MausbSpec {
    /// Applies a single parsed `mausb` modifier onto this specification.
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
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("devhandle", FieldVal::U64(v)) => {
                self.devhandle = Some(u16::try_from(*v).map_err(|_| "devhandle out of range")?);
            }
            ("ephandle", FieldVal::U64(v)) => {
                self.ephandle = Some(u16::try_from(*v).map_err(|_| "ephandle out of range")?);
            }
            ("devaddr", FieldVal::U64(v)) => {
                self.devaddr = Some(u8::try_from(*v).map_err(|_| "devaddr out of range")?);
            }
            ("ssid", FieldVal::U64(v)) => {
                self.ssid = Some(u8::try_from(*v).map_err(|_| "ssid out of range")?);
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u8::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("token", FieldVal::U64(v)) => {
                self.token = Some(u16::try_from(*v).map_err(|_| "token out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("reqid", FieldVal::U64(v)) => {
                self.reqid = Some(u8::try_from(*v).map_err(|_| "reqid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
