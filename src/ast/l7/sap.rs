//! Session Announcement Protocol (SAP/SDP) (`sap`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 2974 (SAP) + RFC 8866 (SDP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// Session Announcement Protocol (SAP/SDP) (`sap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SapSpec<'a> {
    /// 3-bit SAP version (default 1) (`version`, range/enum: `0..=7`).
    pub version: Option<u8>,
    /// Originating source address is IPv6 (A bit) (`ipv6addr`, range/enum: `true|false`).
    pub ipv6addr: Option<bool>,
    /// Session deletion message type (T bit) (`deletion`, range/enum: `true|false`).
    pub deletion: Option<bool>,
    /// Payload encrypted bit (E bit) (`encrypted`, range/enum: `true|false`).
    pub encrypted: Option<bool>,
    /// Payload zlib-compressed bit (C bit) (`compressed`, range/enum: `true|false`).
    pub compressed: Option<bool>,
    /// 16-bit message identifier hash (default 0x1234) (`msgidhash`, range/enum: `0..=65535`).
    pub msgidhash: Option<u16>,
    /// Originating source IP address field (`originip`, range/enum: `IPv4/IPv6`).
    pub originip: Option<&'a str>,
    /// Null-terminated payload MIME type (`mimetype`, range/enum: `1..=64 ASCII`).
    pub mimetype: Option<&'a str>,
    /// SDP s= session name (`sessionname`, range/enum: `1..=64 ASCII`).
    pub sessionname: Option<&'a str>,
    /// SDP m= media port (`mediaport`, range/enum: `1..=65535`).
    pub mediaport: Option<u16>,
    /// SDP c= multicast connection IP (`groupip`, range/enum: `IPv4`).
    pub groupip: Option<&'a str>,
    /// SDP a=rtpmap attribute (`rtpmap`, range/enum: `1..=64 ASCII`).
    pub rtpmap: Option<&'a str>,
    /// Override full SDP payload body (`sdp`, range/enum: `0..=1024 ASCII`).
    pub sdp: Option<&'a str>,
}

impl<'a> SapSpec<'a> {
    /// Applies a single parsed `sap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("ipv6addr", FieldVal::Bool(v)) => self.ipv6addr = Some(*v),
            ("ipv6addr", FieldVal::Flag) => self.ipv6addr = Some(true),
            ("deletion", FieldVal::Bool(v)) => self.deletion = Some(*v),
            ("deletion", FieldVal::Flag) => self.deletion = Some(true),
            ("encrypted", FieldVal::Bool(v)) => self.encrypted = Some(*v),
            ("encrypted", FieldVal::Flag) => self.encrypted = Some(true),
            ("compressed", FieldVal::Bool(v)) => self.compressed = Some(*v),
            ("compressed", FieldVal::Flag) => self.compressed = Some(true),
            ("msgidhash", FieldVal::U64(v)) => {
                self.msgidhash = Some(u16::try_from(*v).map_err(|_| "msgidhash out of range")?)
            }
            ("originip", FieldVal::Str(v)) => self.originip = Some(*v),
            ("mimetype", FieldVal::Str(v)) => self.mimetype = Some(*v),
            ("sessionname", FieldVal::Str(v)) => self.sessionname = Some(*v),
            ("mediaport", FieldVal::U64(v)) => {
                self.mediaport = Some(u16::try_from(*v).map_err(|_| "mediaport out of range")?)
            }
            ("groupip", FieldVal::Str(v)) => self.groupip = Some(*v),
            ("rtpmap", FieldVal::Str(v)) => self.rtpmap = Some(*v),
            ("sdp", FieldVal::Str(v)) => self.sdp = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
