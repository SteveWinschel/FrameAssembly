//! Point-to-Point Tunneling Protocol (PPTP) (`pptp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2637 (PPTP). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Point-to-Point Tunneling Protocol (PPTP) (`pptp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PptpSpec<'a> {
    /// PPTP message type (1=Control) (`msgtype`, range/enum: `control|mgmt|u16`).
    pub msgtype: Option<&'a str>,
    /// Control message type (1=Start-Control-Connection-Request) (`ctrltype`, range/enum: `sccrq|sccrp|stopccrq|stopccrp|echorq|echorp|ocrq|ocrp|icrq|icrp|ccrq|cdn|u16`).
    pub ctrltype: Option<&'a str>,
    /// Magic cookie (default 0x1A2B3C4D) (`cookie`, range/enum: `0..=4294967295`).
    pub cookie: Option<u32>,
    /// Protocol version (0x0100 = 1.0) (`version`, range/enum: `0..=65535`).
    pub version: Option<u16>,
    /// Framing capabilities bitmask (1=Async, 2=Sync) (`framing`, range/enum: `0..=3`).
    pub framing: Option<u32>,
    /// Bearer capabilities bitmask (1=Analog, 2=Digital) (`bearer`, range/enum: `0..=3`).
    pub bearer: Option<u32>,
    /// Maximum channels supported (`maxchannels`, range/enum: `0..=65535`).
    pub maxchannels: Option<u16>,
    /// Firmware revision (`firmware`, range/enum: `0..=65535`).
    pub firmware: Option<u16>,
    /// 64-byte null-padded host name (`hostname`, range/enum: `0..=63 ASCII`).
    pub hostname: Option<&'a str>,
    /// 64-byte null-padded vendor string (`vendor`, range/enum: `0..=63 ASCII`).
    pub vendor: Option<&'a str>,
    /// Call ID for call control messages (`callid`, range/enum: `0..=65535`).
    pub callid: Option<u16>,
}

impl<'a> PptpSpec<'a> {
    /// Applies a single parsed `pptp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("ctrltype", FieldVal::Str(v)) => self.ctrltype = Some(*v),
            ("cookie", FieldVal::U64(v)) => {
                self.cookie = Some(u32::try_from(*v).map_err(|_| "cookie out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u16::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("framing", FieldVal::U64(v)) => {
                self.framing = Some(u32::try_from(*v).map_err(|_| "framing out of range")?)
            }
            ("bearer", FieldVal::U64(v)) => {
                self.bearer = Some(u32::try_from(*v).map_err(|_| "bearer out of range")?)
            }
            ("maxchannels", FieldVal::U64(v)) => {
                self.maxchannels = Some(u16::try_from(*v).map_err(|_| "maxchannels out of range")?)
            }
            ("firmware", FieldVal::U64(v)) => {
                self.firmware = Some(u16::try_from(*v).map_err(|_| "firmware out of range")?)
            }
            ("hostname", FieldVal::Str(v)) => self.hostname = Some(*v),
            ("vendor", FieldVal::Str(v)) => self.vendor = Some(*v),
            ("callid", FieldVal::U64(v)) => {
                self.callid = Some(u16::try_from(*v).map_err(|_| "callid out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
