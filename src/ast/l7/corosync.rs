//! Corosync Totemnet Cluster Transport (`corosync`) Abstract Syntax Tree definitions.
//!
//! Standard: Corosync Totemnet Security Header Protocol (UDP 5404-5405). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Corosync Totemnet Cluster Transport (`corosync`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CorosyncSpec {
    /// SHA-1/HMAC security header digest (`hashdigest`, range/enum: `20B`).
    pub hashdigest: Option<Vec<u8>>,
    /// 16-byte cryptographic salt/IV (`salt`, range/enum: `16B`).
    pub salt: Option<Vec<u8>>,
    /// Cipher/hash algorithm selector (`cryptotype`, range/enum: `0..255`).
    pub cryptotype: Option<u8>,
    /// Key identifier byte (`cryptokey`, range/enum: `0..255`).
    pub cryptokey: Option<u8>,
    /// Encrypted or plaintext TotemSRP payload (`body`, range/enum: `0..1400B`).
    pub body: Option<Vec<u8>>,
}

impl<'a> CorosyncSpec {
    /// Applies a single parsed `corosync` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hashdigest", FieldVal::Bytes(v)) => self.hashdigest = Some(v.clone()),
            ("salt", FieldVal::Bytes(v)) => self.salt = Some(v.clone()),
            ("cryptotype", FieldVal::U64(v)) => {
                self.cryptotype = Some(u8::try_from(*v).map_err(|_| "cryptotype out of range")?);
            }
            ("cryptokey", FieldVal::U64(v)) => {
                self.cryptokey = Some(u8::try_from(*v).map_err(|_| "cryptokey out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
