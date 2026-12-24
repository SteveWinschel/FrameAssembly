//! Ethereum devp2p RLPx (`devp2p`) Abstract Syntax Tree definitions.
//!
//! Standard: Ethereum devp2p RLPx Spec (<https://github.com/ethereum/devp2p/blob/master/rlpx.md>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Ethereum devp2p RLPx (`devp2p`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Devp2pSpec<'a> {
    /// 2-byte BE ECIES auth packet length (`authsize`, range/enum: `2..=65535`).
    pub authsize: Option<u16>,
    /// RLPx auth/ack ciphertext (`authdata`, range/enum: `0..2048 bytes`).
    pub authdata: Option<Vec<u8>>,
    /// Logical Hello protocolVersion (`rlpver`, range/enum: `4..=5`).
    pub rlpver: Option<u8>,
    /// Logical Hello clientId (`clientid`, range/enum: `UTF-8`).
    pub clientid: Option<&'a str>,
    /// Logical Hello listenPort (`listenport`, range/enum: `0..=65535`).
    pub listenport: Option<u16>,
}

impl<'a> Devp2pSpec<'a> {
    /// Applies a single parsed `devp2p` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("authsize", FieldVal::U64(v)) => {
                self.authsize = Some(u16::try_from(*v).map_err(|_| "authsize out of range")?);
            }
            ("authdata", FieldVal::Bytes(v)) => self.authdata = Some(v.clone()),
            ("rlpver", FieldVal::U64(v)) => {
                self.rlpver = Some(u8::try_from(*v).map_err(|_| "rlpver out of range")?);
            }
            ("clientid", FieldVal::Str(v)) => self.clientid = Some(*v),
            ("listenport", FieldVal::U64(v)) => {
                self.listenport = Some(u16::try_from(*v).map_err(|_| "listenport out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
