//! Lenbrook Service Discovery Protocol (LSDP) (`lsdp`) Abstract Syntax Tree definitions.
//!
//! Standard: Lenbrook/BluOS LSDP. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Lenbrook Service Discovery Protocol (LSDP) (`lsdp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LsdpSpec<'a> {
    /// LSDP header length prefix byte (`hdrlen`, range/enum: `6..=255`).
    pub hdrlen: Option<u8>,
    /// LSDP protocol version (`version`, range/enum: `1..=255`).
    pub version: Option<u8>,
    /// LSDP message type byte (0=query/count) (`msgtype`, range/enum: `query|announce|delete|u8`).
    pub msgtype: Option<&'a str>,
    /// Number of query/announce records (`count`, range/enum: `0..=255`).
    pub count: Option<u8>,
    /// Service class ID (`classid`, range/enum: `0..=65535`).
    pub classid: Option<u16>,
    /// Device/node identifier string (`nodeid`, range/enum: `0..=64 ASCII`).
    pub nodeid: Option<&'a str>,
    /// Announced device IP address (`addr`, range/enum: `IPv4`).
    pub addr: Option<&'a str>,
    /// Optional TXT record key (`txtkey`, range/enum: `0..=32 ASCII`).
    pub txtkey: Option<&'a str>,
    /// Optional TXT record value (`txtval`, range/enum: `0..=64 ASCII`).
    pub txtval: Option<&'a str>,
    /// Raw trailing LSDP record bytes (`data`, range/enum: `0..=512 bytes`).
    pub data: Option<Vec<u8>>,
}

impl<'a> LsdpSpec<'a> {
    /// Applies a single parsed `lsdp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?)
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("count", FieldVal::U64(v)) => {
                self.count = Some(u8::try_from(*v).map_err(|_| "count out of range")?)
            }
            ("classid", FieldVal::U64(v)) => {
                self.classid = Some(u16::try_from(*v).map_err(|_| "classid out of range")?)
            }
            ("nodeid", FieldVal::Str(v)) => self.nodeid = Some(*v),
            ("addr", FieldVal::Str(v)) => self.addr = Some(*v),
            ("txtkey", FieldVal::Str(v)) => self.txtkey = Some(*v),
            ("txtval", FieldVal::Str(v)) => self.txtval = Some(*v),
            ("data", FieldVal::Bytes(v)) => self.data = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
