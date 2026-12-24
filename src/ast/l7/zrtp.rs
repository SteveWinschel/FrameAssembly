//! ZRTP Media Path Key Negotiation (RFC 6189) (`zrtp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6189 (ZRTP: Media Path Key Agreement for Unicast SRTP). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// ZRTP Media Path Key Negotiation (RFC 6189) (`zrtp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZrtpSpec<'a> {
    /// RTP header version bits (00 for ZRTP) (`version`, range/enum: `0`).
    pub version: Option<u8>,
    /// ZRTP sequence number (`sequence`, range/enum: `0..65535`).
    pub sequence: Option<u16>,
    /// RFC 6189 magic cookie (`cookie`, range/enum: `4 ASCII bytes`).
    pub cookie: Option<&'a str>,
    /// SSRC / Source Identifier (`sourceid`, range/enum: `0..4294967295`).
    pub sourceid: Option<u32>,
    /// Optional handshake message type (Hello, Commit, ...) (`msgtype`, range/enum: `8 ASCII bytes`).
    pub msgtype: Option<&'a str>,
    /// ZRTP message payload/CRC (`data`, range/enum: `bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> ZrtpSpec<'a> {
    /// Applies a single parsed `zrtp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("sequence", FieldVal::U64(v)) => {
                self.sequence = Some(u16::try_from(*v).map_err(|_| "sequence out of range")?);
            }
            ("cookie", FieldVal::Str(v)) => self.cookie = Some(*v),
            ("sourceid", FieldVal::U64(v)) => {
                self.sourceid = Some(u32::try_from(*v).map_err(|_| "sourceid out of range")?);
            }
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
