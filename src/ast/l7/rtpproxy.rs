//! Sippy RTPproxy Control Protocol (`rtpproxy`) Abstract Syntax Tree definitions.
//!
//! Standard: Sippy RTPproxy Wire Protocol. Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use core::net::IpAddr;

/// Sippy RTPproxy Control Protocol (`rtpproxy`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RtpproxySpec<'a> {
    /// Command 'V' (query protocol version) (`versioncmd`, range/enum: `bool`).
    pub versioncmd: bool,
    /// Command 'U' (create/update session) (`update`, range/enum: `bool`).
    pub update: bool,
    /// Command 'L' (lookup session) (`lookup`, range/enum: `bool`).
    pub lookup: bool,
    /// Command 'D' (delete session) (`delete`, range/enum: `bool`).
    pub delete: bool,
    /// Command 'I' (query stats/info) (`info`, range/enum: `bool`).
    pub info: bool,
    /// Command 'R' (record session) (`record`, range/enum: `bool`).
    pub record: bool,
    /// Command 'Q' (query session) (`query`, range/enum: `bool`).
    pub query: bool,
    /// Transaction cookie prefix (`cookie`, range/enum: `ASCII token`).
    pub cookie: Option<&'a str>,
    /// Single-letter command code and flags (`cmd`, range/enum: `ASCII`).
    pub cmd: Option<&'a str>,
    /// SIP Call-ID for U/L/D/Q (`callid`, range/enum: `ASCII`).
    pub callid: Option<&'a str>,
    /// Remote RTP endpoint IP (`mediaip`, range/enum: `IPv4/IPv6`).
    pub mediaip: Option<IpAddr>,
    /// Remote RTP endpoint port (`mediaport`, range/enum: `1..65535`).
    pub mediaport: Option<u16>,
    /// SIP From tag (`fromtag`, range/enum: `ASCII`).
    pub fromtag: Option<&'a str>,
    /// SIP To tag (`totag`, range/enum: `ASCII`).
    pub totag: Option<&'a str>,
}

impl<'a> RtpproxySpec<'a> {
    /// Applies a single parsed `rtpproxy` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("versioncmd", FieldVal::Flag) => self.versioncmd = true,
            ("update", FieldVal::Flag) => self.update = true,
            ("lookup", FieldVal::Flag) => self.lookup = true,
            ("delete", FieldVal::Flag) => self.delete = true,
            ("info", FieldVal::Flag) => self.info = true,
            ("record", FieldVal::Flag) => self.record = true,
            ("query", FieldVal::Flag) => self.query = true,
            ("cookie", FieldVal::Str(v)) => self.cookie = Some(*v),
            ("cmd", FieldVal::Str(v)) => self.cmd = Some(*v),
            ("callid", FieldVal::Str(v)) => self.callid = Some(*v),
            ("mediaip", FieldVal::Ip(v)) => self.mediaip = Some(*v),
            ("mediaport", FieldVal::U64(v)) => {
                self.mediaport = Some(u16::try_from(*v).map_err(|_| "mediaport out of range")?)
            }
            ("fromtag", FieldVal::Str(v)) => self.fromtag = Some(*v),
            ("totag", FieldVal::Str(v)) => self.totag = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
