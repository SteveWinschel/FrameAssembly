//! BitTorrent Local Service Discovery (`lsd`) Abstract Syntax Tree definitions.
//!
//! Standard: BitTorrent BEP 14 (Local Service Discovery). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// BitTorrent Local Service Discovery (`lsd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LsdSpec<'a> {
    /// Host header multicast address:port (`hosthdr`, range/enum: `1..64 bytes`).
    pub hosthdr: Option<&'a str>,
    /// Advertised BitTorrent listening port (`port`, range/enum: `1..65535`).
    pub port: Option<u16>,
    /// 40-hex-char SHA-1 swarm infohash (`infohash`, range/enum: `20 bytes`).
    pub infohash: Option<Vec<u8>>,
    /// Optional opaque BEP 14 sender cookie (`cookie`, range/enum: `0..64 bytes`).
    pub cookie: Option<&'a str>,
}

impl<'a> LsdSpec<'a> {
    /// Applies a single parsed `lsd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("port", FieldVal::U64(v)) => {
                self.port = Some(u16::try_from(*v).map_err(|_| "port out of range")?);
            }
            ("infohash", FieldVal::Bytes(v)) => self.infohash = Some(v.clone()),
            ("cookie", FieldVal::Str(v)) => self.cookie = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
