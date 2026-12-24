//! Gnutella P2P Protocol (`gnutella`) Abstract Syntax Tree definitions.
//!
//! Standard: Gnutella v0.4 / v0.6 Protocol (TCP 6346). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// Gnutella P2P Protocol (`gnutella`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GnutellaSpec<'a> {
    /// Emit ASCII CONNECT handshake or 23B binary descriptor. (`mode`, range/enum: `handshake|ping|pong|query|push`).
    pub mode: Option<&'a str>,
    /// Handshake version string ('0.4'/'0.6'). (`version`, range/enum: `string`).
    pub version: Option<&'a str>,
    /// 16-byte Descriptor GUID ('gnutella.header.id'). (`descid`, range/enum: `16 bytes`).
    pub descid: Option<Vec<u8>>,
    /// Descriptor payload code ('gnutella.header.payload'). (`desctype`, range/enum: `0x00|0x01|0x40|0x80|0x81`).
    pub desctype: Option<u8>,
    /// Gnutella hop TTL ('gnutella.header.ttl'). (`gttl`, range/enum: `0..=255`).
    pub gttl: Option<u8>,
    /// Hop counter ('gnutella.header.hops'). (`hops`, range/enum: `0..=255`).
    pub hops: Option<u8>,
    /// Pong listening port ('gnutella.pong.port'). (`pongport`, range/enum: `0..=65535`).
    pub pongport: Option<u16>,
    /// Pong advertised IPv4 ('gnutella.pong.ip'). (`pongip`, range/enum: `IPv4`).
    pub pongip: Option<IpAddr>,
    /// Pong shared file count ('gnutella.pong.files'). (`files`, range/enum: `0..=0xffffffff`).
    pub files: Option<u32>,
    /// Pong shared kilobytes ('gnutella.pong.kbytes'). (`kbytes`, range/enum: `0..=0xffffffff`).
    pub kbytes: Option<u32>,
    /// Query search term ('gnutella.query.search'). (`search`, range/enum: `string`).
    pub search: Option<&'a str>,
}

impl<'a> GnutellaSpec<'a> {
    /// Applies a single parsed `gnutella` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("mode", FieldVal::Str(v)) => self.mode = Some(*v),
            ("version", FieldVal::Str(v)) => self.version = Some(*v),
            ("descid", FieldVal::Bytes(v)) => self.descid = Some(v.clone()),
            ("desctype", FieldVal::U64(v)) => {
                self.desctype = Some(u8::try_from(*v).map_err(|_| "desctype out of range")?)
            }
            ("gttl", FieldVal::U64(v)) => {
                self.gttl = Some(u8::try_from(*v).map_err(|_| "gttl out of range")?)
            }
            ("hops", FieldVal::U64(v)) => {
                self.hops = Some(u8::try_from(*v).map_err(|_| "hops out of range")?)
            }
            ("pongport", FieldVal::U64(v)) => {
                self.pongport = Some(u16::try_from(*v).map_err(|_| "pongport out of range")?)
            }
            ("pongip", FieldVal::Ip(v)) => self.pongip = Some(*v),
            ("files", FieldVal::U64(v)) => {
                self.files = Some(u32::try_from(*v).map_err(|_| "files out of range")?)
            }
            ("kbytes", FieldVal::U64(v)) => {
                self.kbytes = Some(u32::try_from(*v).map_err(|_| "kbytes out of range")?)
            }
            ("search", FieldVal::Str(v)) => self.search = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
