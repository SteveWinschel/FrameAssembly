//! Monero Levin P2P Protocol (`monero`) Abstract Syntax Tree definitions.
//!
//! Standard: Monero P2P Levin Bucket Header Specification (TCP 18080). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Monero Levin P2P Protocol (`monero`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MoneroSpec {
    /// 8-byte Levin network signature (mainnet default) (`signature`, range/enum: `8 bytes`).
    pub signature: Option<Vec<u8>>,
    /// have_to_return_data byte (`expectresp`, range/enum: `flag`).
    pub expectresp: Option<bool>,
    /// Levin command ID (1001=HANDSHAKE, 1002=TIMED_SYNC, 1003=PING, 1007=SUPPORT_FLAGS, 2001=NEW_BLOCK) (`command`, range/enum: `0..4294967295`).
    pub command: Option<u32>,
    /// Levin return code (`retcode`, range/enum: `-2147483648..2147483647`).
    pub retcode: Option<i32>,
    /// Flags (1=REQ, 2=RSP, 4=START_FRAG, 8=END_FRAG) (`flags`, range/enum: `0..15`).
    pub flags: Option<u32>,
    /// Levin protocol version (`version`, range/enum: `1..2`).
    pub version: Option<u32>,
    /// Epee portable-storage payload bytes (`body`, range/enum: `0..4096 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> MoneroSpec {
    /// Applies a single parsed `monero` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("signature", FieldVal::Bytes(v)) => self.signature = Some(v.clone()),
            ("expectresp", FieldVal::Bool(v)) => self.expectresp = Some(*v),
            ("expectresp", FieldVal::Flag) => self.expectresp = Some(true),
            ("command", FieldVal::U64(v)) => {
                self.command = Some(u32::try_from(*v).map_err(|_| "command out of range")?);
            }
            ("retcode", FieldVal::I64(v)) => {
                self.retcode = Some(i32::try_from(*v).map_err(|_| "retcode out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u32::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u32::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
