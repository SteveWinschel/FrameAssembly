//! Amateur Radio AX.25 over IP (`ax25`) Abstract Syntax Tree definitions.
//!
//! Standard: AX.25 Link Access Protocol v2.2 / RFC 1226 / IP Proto 93. Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Amateur Radio AX.25 over IP (`ax25`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ax25Spec<'a> {
    /// Destination callsign (`dstcall`, range/enum: `1..6 ASCII`).
    pub dstcall: Option<&'a str>,
    /// Destination SSID (`dstssid`, range/enum: `0..15`).
    pub dstssid: Option<u8>,
    /// Source callsign (`srccall`, range/enum: `1..6 ASCII`).
    pub srccall: Option<&'a str>,
    /// Source SSID (`srcssid`, range/enum: `0..15`).
    pub srcssid: Option<u8>,
    /// Optional digipeater callsign (`digicall`, range/enum: `1..6 ASCII`).
    pub digicall: Option<&'a str>,
    /// Optional digipeater SSID (`digissid`, range/enum: `0..15`).
    pub digissid: Option<u8>,
    /// Digipeater has-been-repeated bit (`digihbit`, range/enum: `bool`).
    pub digihbit: Option<bool>,
    /// AX.25 control byte (0x03=UI) (`control`, range/enum: `0..255`).
    pub control: Option<u8>,
    /// Shorthand for UI frame (0x03) (`ui`, range/enum: `bool`).
    pub ui: Option<bool>,
    /// Shorthand for SABM (0x2F) (`sabm`, range/enum: `bool`).
    pub sabm: Option<bool>,
    /// Shorthand for UA (0x63) (`ua`, range/enum: `bool`).
    pub ua: Option<bool>,
    /// Layer 3 PID (0xF0=No L3, 0xCC=IP, 0xCD=ARP) (`pid`, range/enum: `0..255`).
    pub pid: Option<u8>,
    /// Information payload string (`info`, range/enum: `ASCII`).
    pub info: Option<&'a str>,
}

impl<'a> Ax25Spec<'a> {
    /// Applies a single parsed `ax25` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dstcall", FieldVal::Str(v)) => self.dstcall = Some(*v),
            ("dstssid", FieldVal::U64(v)) => {
                self.dstssid = Some(u8::try_from(*v).map_err(|_| "dstssid out of range")?)
            }
            ("srccall", FieldVal::Str(v)) => self.srccall = Some(*v),
            ("srcssid", FieldVal::U64(v)) => {
                self.srcssid = Some(u8::try_from(*v).map_err(|_| "srcssid out of range")?)
            }
            ("digicall", FieldVal::Str(v)) => self.digicall = Some(*v),
            ("digissid", FieldVal::U64(v)) => {
                self.digissid = Some(u8::try_from(*v).map_err(|_| "digissid out of range")?)
            }
            ("digihbit", FieldVal::Bool(v)) => self.digihbit = Some(*v),
            ("digihbit", FieldVal::Flag) => self.digihbit = Some(true),
            ("control", FieldVal::U64(v)) => {
                self.control = Some(u8::try_from(*v).map_err(|_| "control out of range")?)
            }
            ("ui", FieldVal::Bool(v)) => self.ui = Some(*v),
            ("ui", FieldVal::Flag) => self.ui = Some(true),
            ("sabm", FieldVal::Bool(v)) => self.sabm = Some(*v),
            ("sabm", FieldVal::Flag) => self.sabm = Some(true),
            ("ua", FieldVal::Bool(v)) => self.ua = Some(*v),
            ("ua", FieldVal::Flag) => self.ua = Some(true),
            ("pid", FieldVal::U64(v)) => {
                self.pid = Some(u8::try_from(*v).map_err(|_| "pid out of range")?)
            }
            ("info", FieldVal::Str(v)) => self.info = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
