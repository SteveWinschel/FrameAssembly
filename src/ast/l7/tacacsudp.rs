//! Classic TACACS (RFC 1492, UDP 49) (`tacacsudp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1492 (An Access Control Protocol, Sometimes Called TACACS). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use core::net::{IpAddr, Ipv4Addr};

/// Classic TACACS (RFC 1492, UDP 49) (`tacacsudp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TacacsudpSpec<'a> {
    /// TACACS/XTACACS version byte (`version`, range/enum: `0x00|0x80`).
    pub version: Option<u8>,
    /// TACACS request type (1=LOGIN, 2=RESPONSE) (`type`, range/enum: `1..12`).
    pub r#type: Option<u8>,
    /// Request/response matching nonce (`nonce`, range/enum: `0..65535`).
    pub nonce: Option<u16>,
    /// Username length (`userlen`, range/enum: `0..255`).
    pub userlen: Option<u8>,
    /// Password length (`passlen`, range/enum: `0..255`).
    pub passlen: Option<u8>,
    /// Server response code (`response`, range/enum: `0..255`).
    pub response: Option<u8>,
    /// Response reason code (`reason`, range/enum: `0..255`).
    pub reason: Option<u8>,
    /// Destination host address (`destaddr`, range/enum: `IPv4`).
    pub destaddr: Option<Ipv4Addr>,
    /// Destination TCP port (`destport`, range/enum: `0..65535`).
    pub destport: Option<u16>,
    /// Optional username string (`username`, range/enum: `0..255 bytes`).
    pub username: Option<&'a str>,
}

impl<'a> TacacsudpSpec<'a> {
    /// Applies a single parsed `tacacsudp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("type", FieldVal::U64(v)) => {
                self.r#type = Some(u8::try_from(*v).map_err(|_| "type out of range")?);
            }
            ("nonce", FieldVal::U64(v)) => {
                self.nonce = Some(u16::try_from(*v).map_err(|_| "nonce out of range")?);
            }
            ("userlen", FieldVal::U64(v)) => {
                self.userlen = Some(u8::try_from(*v).map_err(|_| "userlen out of range")?);
            }
            ("passlen", FieldVal::U64(v)) => {
                self.passlen = Some(u8::try_from(*v).map_err(|_| "passlen out of range")?);
            }
            ("response", FieldVal::U64(v)) => {
                self.response = Some(u8::try_from(*v).map_err(|_| "response out of range")?);
            }
            ("reason", FieldVal::U64(v)) => {
                self.reason = Some(u8::try_from(*v).map_err(|_| "reason out of range")?);
            }
            ("destaddr", FieldVal::Ip(IpAddr::V4(v))) => self.destaddr = Some(*v),
            ("destport", FieldVal::U64(v)) => {
                self.destport = Some(u16::try_from(*v).map_err(|_| "destport out of range")?);
            }
            ("username", FieldVal::Str(v)) => self.username = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
