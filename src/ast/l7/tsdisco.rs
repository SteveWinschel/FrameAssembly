//! Tailscale Magicsock Disco Protocol (`tsdisco`) Abstract Syntax Tree definitions.
//!
//! Standard: Tailscale Open-Source disco/disco.go (<https://github.com/tailscale/tailscale/blob/main/disco/disco.go>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Tailscale Magicsock Disco Protocol (`tsdisco`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TsdiscoSpec {
    /// Magic 'TS\xf0\x9f\x92\xac' (speech balloon) (`magic`, range/enum: `6 bytes`).
    pub magic: Option<Vec<u8>>,
    /// Sender disco NaCl public key (`senderkey`, range/enum: `32 bytes`).
    pub senderkey: Option<Vec<u8>>,
    /// NaCl box nonce (`nonce`, range/enum: `24 bytes`).
    pub nonce: Option<Vec<u8>>,
    /// 1=Ping, 2=Pong, 3=CallMeMaybe (`msgtype`, range/enum: `1..=3`).
    pub msgtype: Option<u8>,
    /// Message version (`msgver`, range/enum: `0..=0`).
    pub msgver: Option<u8>,
    /// Transaction ID (`txid`, range/enum: `12 bytes`).
    pub txid: Option<Vec<u8>>,
    /// Payload / encrypted box bytes (`body`, range/enum: `0..1200 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> TsdiscoSpec {
    /// Applies a single parsed `tsdisco` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("magic", FieldVal::Bytes(v)) => self.magic = Some(v.clone()),
            ("senderkey", FieldVal::Bytes(v)) => self.senderkey = Some(v.clone()),
            ("nonce", FieldVal::Bytes(v)) => self.nonce = Some(v.clone()),
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("msgver", FieldVal::U64(v)) => {
                self.msgver = Some(u8::try_from(*v).map_err(|_| "msgver out of range")?);
            }
            ("txid", FieldVal::Bytes(v)) => self.txid = Some(v.clone()),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
