//! HPFEEDS Honeypot Feeds Protocol (`hpfeeds`) Abstract Syntax Tree definitions.
//!
//! Standard: Honeynet Project HPFEEDS Wire Protocol (TCP 10000). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// HPFEEDS Honeypot Feeds Protocol (`hpfeeds`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HpfeedsSpec<'a> {
    /// Opcode (0=ERROR, 1=INFO, 2=AUTH, 3=PUBLISH, 4=SUBSCRIBE, 5=UNSUBSCRIBE) (`opcode`, range/enum: `0..5`).
    pub opcode: Option<u8>,
    /// Broker server name in INFO message (`server`, range/enum: `0..255 bytes`).
    pub server: Option<&'a str>,
    /// Server authentication nonce in INFO (`nonce`, range/enum: `0..64 bytes`).
    pub nonce: Option<Vec<u8>>,
    /// Client identity string in AUTH/PUBLISH/SUBSCRIBE (`ident`, range/enum: `0..255 bytes`).
    pub ident: Option<&'a str>,
    /// Channel name in PUBLISH/SUBSCRIBE (`channel`, range/enum: `0..255 bytes`).
    pub channel: Option<&'a str>,
    /// SHA-1 auth secret hash in AUTH (`secret`, range/enum: `0..64 bytes`).
    pub secret: Option<Vec<u8>>,
    /// Error string in ERROR message (`errmsg`, range/enum: `0..255 bytes`).
    pub errmsg: Option<&'a str>,
}

impl<'a> HpfeedsSpec<'a> {
    /// Applies a single parsed `hpfeeds` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?);
            }
            ("server", FieldVal::Str(v)) => self.server = Some(*v),
            ("nonce", FieldVal::Bytes(v)) => self.nonce = Some(v.clone()),
            ("ident", FieldVal::Str(v)) => self.ident = Some(*v),
            ("channel", FieldVal::Str(v)) => self.channel = Some(*v),
            ("secret", FieldVal::Bytes(v)) => self.secret = Some(v.clone()),
            ("errmsg", FieldVal::Str(v)) => self.errmsg = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
