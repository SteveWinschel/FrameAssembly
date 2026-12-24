//! TiVoConnect Discovery Protocol (`tivoconnect`) Abstract Syntax Tree definitions.
//!
//! Standard: TiVoConnect Automatic Machine Discovery Protocol (IANA UDP/TCP 2190). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// TiVoConnect Discovery Protocol (`tivoconnect`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TivoconnectSpec<'a> {
    /// tivoconnect= version number (`version`, range/enum: `1..=2`).
    pub version: Option<u8>,
    /// Discovery method field (`method`, range/enum: `broadcast|connected|unicast`).
    pub method: Option<&'a str>,
    /// Platform identifier (e.g., pc, tcd/Series2) (`platform`, range/enum: `1..64 ASCII chars`).
    pub platform: Option<&'a str>,
    /// Advertised machine hostname (`machine`, range/enum: `1..64 ASCII chars`).
    pub machine: Option<&'a str>,
    /// Unique device identity string (`identity`, range/enum: `1..64 ASCII chars`).
    pub identity: Option<&'a str>,
    /// Comma-separated service:port/proto advertisements (`services`, range/enum: `1..255 ASCII chars`).
    pub services: Option<&'a str>,
    /// Optional swversion= field (`swversion`, range/enum: `0..32 ASCII chars`).
    pub swversion: Option<&'a str>,
    /// Use CRLF line endings instead of LF (`crlf`, range/enum: `true|false`).
    pub crlf: Option<bool>,
    /// Use TCP port 2190 instead of UDP 2190 (`tcp`, range/enum: `true|false`).
    pub tcp: Option<bool>,
    /// Optional extra key=value line (`extra`, range/enum: `0..255 ASCII chars`).
    pub extra: Option<&'a str>,
}

impl<'a> TivoconnectSpec<'a> {
    /// Applies a single parsed `tivoconnect` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("platform", FieldVal::Str(v)) => self.platform = Some(*v),
            ("machine", FieldVal::Str(v)) => self.machine = Some(*v),
            ("identity", FieldVal::Str(v)) => self.identity = Some(*v),
            ("services", FieldVal::Str(v)) => self.services = Some(*v),
            ("swversion", FieldVal::Str(v)) => self.swversion = Some(*v),
            ("crlf", FieldVal::Bool(v)) => self.crlf = Some(*v),
            ("crlf", FieldVal::Flag) => self.crlf = Some(true),
            ("tcp", FieldVal::Bool(v)) => self.tcp = Some(*v),
            ("tcp", FieldVal::Flag) => self.tcp = Some(true),
            ("extra", FieldVal::Str(v)) => self.extra = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
