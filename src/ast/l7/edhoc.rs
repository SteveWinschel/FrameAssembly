//! RFC 9528 Ephemeral Diffie-Hellman Over COSE (EDHOC over CoAP) (`edhoc`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// RFC 9528 Ephemeral Diffie-Hellman Over COSE (EDHOC over CoAP) (`edhoc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EdhocSpec {
    /// EDHOC authentication method (`0..=3`, default `3`).
    pub method: Option<u8>,
    /// EDHOC cipher suite ID (default `6`).
    pub suite: Option<u8>,
    /// Ephemeral public key `G_X` bytes.
    pub gx: Option<Vec<u8>>,
    /// Connection identifier `C_I` (default `14`).
    pub cid: Option<u8>,
    /// CoAP Message ID (default `1`).
    pub msgid: Option<u16>,
    /// Prepend RFC 9528 CBOR `true` (`0xF5`) correlation byte.
    pub prependtrue: Option<bool>,
}

impl<'a> EdhocSpec {
    /// Applies a single parsed `edhoc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::U64(v)) => {
                self.method = Some(u8::try_from(*v).map_err(|_| "method out of range")?)
            }
            ("suite", FieldVal::U64(v)) => {
                self.suite = Some(u8::try_from(*v).map_err(|_| "suite out of range")?)
            }
            ("gx", FieldVal::Bytes(v)) => self.gx = Some(v.clone()),
            ("cid", FieldVal::U64(v)) => {
                self.cid = Some(u8::try_from(*v).map_err(|_| "cid out of range")?)
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("prependtrue", FieldVal::Bool(v)) => self.prependtrue = Some(*v),
            ("prependtrue", FieldVal::Flag) => self.prependtrue = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
