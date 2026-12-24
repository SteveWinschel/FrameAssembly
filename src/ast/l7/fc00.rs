//! cjdns CryptoAuth (fc00) Handshake (`fc00`) Abstract Syntax Tree definitions.
//!
//! Standard: cjdns CryptoAuth Wire Protocol. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// cjdns CryptoAuth (fc00) Handshake (`fc00`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Fc00Spec {
    /// Session state (0=handshake) (`sessstate`, range/enum: `0..4294967295`).
    pub sessstate: Option<u32>,
    /// 20-byte CryptoAuth session nonce (`nonce`, range/enum: `20B`).
    pub nonce: Option<Vec<u8>>,
    /// Challenge type/hash/Poly1305 prefix (`authchal`, range/enum: `12B`).
    pub authchal: Option<Vec<u8>>,
    /// Sender Curve25519 public key (`pubkey`, range/enum: `32B`).
    pub pubkey: Option<Vec<u8>>,
    /// Encrypted authenticator & ciphertext (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> Fc00Spec {
    /// Applies a single parsed `fc00` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessstate", FieldVal::U64(v)) => {
                self.sessstate = Some(u32::try_from(*v).map_err(|_| "sessstate out of range")?);
            }
            ("nonce", FieldVal::Bytes(v)) => self.nonce = Some(v.clone()),
            ("authchal", FieldVal::Bytes(v)) => self.authchal = Some(v.clone()),
            ("pubkey", FieldVal::Bytes(v)) => self.pubkey = Some(v.clone()),
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
