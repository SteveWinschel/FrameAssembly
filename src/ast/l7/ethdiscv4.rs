//! Ethereum Node Discovery v4 (discv4) (`ethdiscv4`) Abstract Syntax Tree definitions.
//!
//! Standard: Ethereum devp2p discv4 Spec (<https://github.com/ethereum/devp2p/blob/master/discv4.md>). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Ethereum Node Discovery v4 (discv4) (`ethdiscv4`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ethdiscv4Spec {
    /// Keccak-256 hash over sig||type||data (`dochash`, range/enum: `32 bytes`).
    pub dochash: Option<Vec<u8>>,
    /// secp256k1 recoverable signature (`sig`, range/enum: `65 bytes`).
    pub sig: Option<Vec<u8>>,
    /// 1=Ping, 2=Pong, 3=FindNode, 4=Neighbors, 5=ENRRequest, 6=ENRResponse (`pktkind`, range/enum: `1..=6`).
    pub pktkind: Option<u8>,
    /// discv4 version field (`version`, range/enum: `4..=4`).
    pub version: Option<u8>,
    /// RLP-encoded packet body (`rlpdata`, range/enum: `0..1180 bytes`).
    pub rlpdata: Option<Vec<u8>>,
}

impl<'a> Ethdiscv4Spec {
    /// Applies a single parsed `ethdiscv4` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("dochash", FieldVal::Bytes(v)) => self.dochash = Some(v.clone()),
            ("sig", FieldVal::Bytes(v)) => self.sig = Some(v.clone()),
            ("pktkind", FieldVal::U64(v)) => {
                self.pktkind = Some(u8::try_from(*v).map_err(|_| "pktkind out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("rlpdata", FieldVal::Bytes(v)) => self.rlpdata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
