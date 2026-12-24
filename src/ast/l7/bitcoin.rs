//! Bitcoin P2P Network Protocol (`bitcoin`) Abstract Syntax Tree definitions.
//!
//! Standard: Bitcoin Core P2P Protocol (TCP 8333 mainnet). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Bitcoin P2P Network Protocol (`bitcoin`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BitcoinSpec<'a> {
    /// Network magic (mainnet=0xF9BEB4D9) (`magic`, range/enum: `0..4294967295`).
    pub magic: Option<u32>,
    /// ASCII command name (version/verack/inv/tx/block/ping/pong) (`cmd`, range/enum: `1..12B`).
    pub cmd: Option<&'a str>,
    /// Payload byte length (`length`, range/enum: `0..33554432`).
    pub length: Option<u32>,
    /// First 4 bytes of SHA256d(payload) (`checksum`, range/enum: `0..4294967295`).
    pub checksum: Option<u32>,
    /// Version message protocol version (`protover`, range/enum: `0..4294967295`).
    pub protover: Option<u32>,
    /// Node service bitmask (`services`, range/enum: `0..18446744073709551615`).
    pub services: Option<u64>,
    /// Unix timestamp (`timestamp`, range/enum: `0..18446744073709551615`).
    pub timestamp: Option<u64>,
    /// BIP-14 user agent string (`useragent`, range/enum: `0..255B`).
    pub useragent: Option<&'a str>,
    /// Best block height (`startheight`, range/enum: `0..4294967295`).
    pub startheight: Option<u32>,
    /// Ping/version nonce (`nonce`, range/enum: `0..18446744073709551615`).
    pub nonce: Option<u64>,
    /// Raw command payload (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> BitcoinSpec<'a> {
    /// Applies a single parsed `bitcoin` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::U64(v)) => {
                self.magic = Some(u32::try_from(*v).map_err(|_| "magic out of range")?);
            }
            ("cmd", FieldVal::Str(v)) => self.cmd = Some(*v),
            ("length", FieldVal::U64(v)) => {
                self.length = Some(u32::try_from(*v).map_err(|_| "length out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u32::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            ("protover", FieldVal::U64(v)) => {
                self.protover = Some(u32::try_from(*v).map_err(|_| "protover out of range")?);
            }
            ("services", FieldVal::U64(v)) => self.services = Some(*v),
            ("timestamp", FieldVal::U64(v)) => self.timestamp = Some(*v),
            ("useragent", FieldVal::Str(v)) => self.useragent = Some(*v),
            ("startheight", FieldVal::U64(v)) => {
                self.startheight = Some(u32::try_from(*v).map_err(|_| "startheight out of range")?);
            }
            ("nonce", FieldVal::U64(v)) => self.nonce = Some(*v),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
