//! Performance Co-Pilot Proxy (pmproxy) (`pmproxy`) Abstract Syntax Tree definitions.
//!
//! Standard: Performance Co-Pilot pmproxy Protocol. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Performance Co-Pilot Proxy (pmproxy) (`pmproxy`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PmproxySpec<'a> {
    /// Endpoint banner role (pmproxy-server / pmproxy-client) (`role`, range/enum: `server|client`).
    pub role: Option<&'a str>,
    /// pmproxy protocol version (`version`, range/enum: `1..=9`).
    pub version: Option<u8>,
    /// Optional target pmcd hostname line (`targethost`, range/enum: `0..=128 ASCII`).
    pub targethost: Option<&'a str>,
    /// Optional target pmcd port (`targetport`, range/enum: `1..=65535`).
    pub targetport: Option<u16>,
    /// Use CRLF line ending instead of LF (`crlf`, range/enum: `true|false`).
    pub crlf: Option<bool>,
    /// Override full ASCII banner string (`banner`, range/enum: `0..=128 ASCII`).
    pub banner: Option<&'a str>,
    /// Append secure flag token (`secure`, range/enum: `true|false`).
    pub secure: Option<bool>,
    /// Optional username hint (`authuser`, range/enum: `0..=64 ASCII`).
    pub authuser: Option<&'a str>,
    /// Override full payload line (`raw`, range/enum: `0..=512 ASCII`).
    pub raw: Option<&'a str>,
    /// Optional trailing banner parameters (`extras`, range/enum: `0..=128 ASCII`).
    pub extras: Option<&'a str>,
}

impl<'a> PmproxySpec<'a> {
    /// Applies a single parsed `pmproxy` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("role", FieldVal::Str(v)) => self.role = Some(*v),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("targethost", FieldVal::Str(v)) => self.targethost = Some(*v),
            ("targetport", FieldVal::U64(v)) => {
                self.targetport = Some(u16::try_from(*v).map_err(|_| "targetport out of range")?)
            }
            ("crlf", FieldVal::Bool(v)) => self.crlf = Some(*v),
            ("crlf", FieldVal::Flag) => self.crlf = Some(true),
            ("banner", FieldVal::Str(v)) => self.banner = Some(*v),
            ("secure", FieldVal::Bool(v)) => self.secure = Some(*v),
            ("secure", FieldVal::Flag) => self.secure = Some(true),
            ("authuser", FieldVal::Str(v)) => self.authuser = Some(*v),
            ("raw", FieldVal::Str(v)) => self.raw = Some(*v),
            ("extras", FieldVal::Str(v)) => self.extras = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
