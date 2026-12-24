//! RFC 9458 Oblivious HTTP (OHTTP over HTTP `message/ohttp-req`) (`ohttp`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// RFC 9458 Oblivious HTTP (OHTTP over HTTP `message/ohttp-req`) (`ohttp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OhttpSpec {
    /// HPKE key configuration ID (default `1`).
    pub keyid: Option<u8>,
    /// HPKE KEM ID (default `0x0020` DHKEM X25519).
    pub kem: Option<u16>,
    /// HPKE KDF ID (default `0x0001` HKDF-SHA256).
    pub kdf: Option<u16>,
    /// HPKE AEAD ID (default `0x0001` AES-128-GCM).
    pub aead: Option<u16>,
    /// Encapsulated KEM shared secret bytes.
    pub enc: Option<Vec<u8>>,
    /// Use `message/ohttp-res` media type.
    pub response: Option<bool>,
    /// Use `application/ohttp-keys` media type.
    pub keyconfig: Option<bool>,
}

impl<'a> OhttpSpec {
    /// Applies a single parsed `ohttp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("keyid", FieldVal::U64(v)) => {
                self.keyid = Some(u8::try_from(*v).map_err(|_| "keyid out of range")?)
            }
            ("kem", FieldVal::U64(v)) => {
                self.kem = Some(u16::try_from(*v).map_err(|_| "kem out of range")?)
            }
            ("kdf", FieldVal::U64(v)) => {
                self.kdf = Some(u16::try_from(*v).map_err(|_| "kdf out of range")?)
            }
            ("aead", FieldVal::U64(v)) => {
                self.aead = Some(u16::try_from(*v).map_err(|_| "aead out of range")?)
            }
            ("enc", FieldVal::Bytes(v)) => self.enc = Some(v.clone()),
            ("response", FieldVal::Bool(v)) => self.response = Some(*v),
            ("response", FieldVal::Flag) => self.response = Some(true),
            ("keyconfig", FieldVal::Bool(v)) => self.keyconfig = Some(*v),
            ("keyconfig", FieldVal::Flag) => self.keyconfig = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
