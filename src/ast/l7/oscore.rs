//! RFC 8613 Object Security for Constrained RESTful Environments (OSCORE over CoAP) (`oscore`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// RFC 8613 Object Security for Constrained RESTful Environments (OSCORE over CoAP) (`oscore`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OscoreSpec {
    /// OSCORE Partial IV bytes (default `01`).
    pub piv: Option<Vec<u8>>,
    /// OSCORE Key ID bytes (default `00`).
    pub kid: Option<Vec<u8>>,
    /// Optional OSCORE Key ID Context bytes.
    pub kidctx: Option<Vec<u8>>,
    /// CoAP Message ID (default `2`).
    pub msgid: Option<u16>,
    /// COSE_Encrypt0 protected payload bytes.
    pub ciphertext: Option<Vec<u8>>,
}

impl<'a> OscoreSpec {
    /// Applies a single parsed `oscore` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("piv", FieldVal::Bytes(v)) => self.piv = Some(v.clone()),
            ("kid", FieldVal::Bytes(v)) => self.kid = Some(v.clone()),
            ("kidctx", FieldVal::Bytes(v)) => self.kidctx = Some(v.clone()),
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("ciphertext", FieldVal::Bytes(v)) => self.ciphertext = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
