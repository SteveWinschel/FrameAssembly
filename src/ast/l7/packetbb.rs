//! RFC 5444 PacketBB (MANET Generalized Packet/Message Format) (`packetbb`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5444 (MANET PacketBB). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// RFC 5444 PacketBB (MANET Generalized Packet/Message Format) (`packetbb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PacketbbSpec<'a> {
    /// 4-bit PacketBB version (must be 0) (`version`, range/enum: `0..=15`).
    pub version: Option<u8>,
    /// 4-bit packet header flags (`pktflags`, range/enum: `0..=15`).
    pub pktflags: Option<u8>,
    /// Include packet sequence number (`hasseq`, range/enum: `true|false`).
    pub hasseq: Option<bool>,
    /// Packet sequence number (when hasseq=true) (`pktseq`, range/enum: `0..=65535`).
    pub pktseq: Option<u16>,
    /// MANET message type (0=HELLO, 1=TC) (`msgtype`, range/enum: `hello|tc|u8`).
    pub msgtype: Option<&'a str>,
    /// Message flags byte (`msgflags`, range/enum: `0..=255`).
    pub msgflags: Option<u8>,
    /// 4-bit msg-addr-length minus 1 (0 =&gt; 1B) (`addrlen`, range/enum: `0..=15`).
    pub addrlen: Option<u8>,
    /// Include originator address (`hasorigin`, range/enum: `true|false`).
    pub hasorigin: Option<bool>,
    /// Originator IPv4 (sets addrlen=3 & hasorigin) (`originip`, range/enum: `IPv4`).
    pub originip: Option<&'a str>,
    /// Message TLV block length (`tlvlen`, range/enum: `0..=512`).
    pub tlvlen: Option<u16>,
}

impl<'a> PacketbbSpec<'a> {
    /// Applies a single parsed `packetbb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("pktflags", FieldVal::U64(v)) => {
                self.pktflags = Some(u8::try_from(*v).map_err(|_| "pktflags out of range")?)
            }
            ("hasseq", FieldVal::Bool(v)) => self.hasseq = Some(*v),
            ("hasseq", FieldVal::Flag) => self.hasseq = Some(true),
            ("pktseq", FieldVal::U64(v)) => {
                self.pktseq = Some(u16::try_from(*v).map_err(|_| "pktseq out of range")?)
            }
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("msgflags", FieldVal::U64(v)) => {
                self.msgflags = Some(u8::try_from(*v).map_err(|_| "msgflags out of range")?)
            }
            ("addrlen", FieldVal::U64(v)) => {
                self.addrlen = Some(u8::try_from(*v).map_err(|_| "addrlen out of range")?)
            }
            ("hasorigin", FieldVal::Bool(v)) => self.hasorigin = Some(*v),
            ("hasorigin", FieldVal::Flag) => self.hasorigin = Some(true),
            ("originip", FieldVal::Str(v)) => self.originip = Some(*v),
            ("tlvlen", FieldVal::U64(v)) => {
                self.tlvlen = Some(u16::try_from(*v).map_err(|_| "tlvlen out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
