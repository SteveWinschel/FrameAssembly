//! RFC 9052 CBOR Object Signing and Encryption (COSE over HTTP `application/cose`) (`cose`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// RFC 9052 CBOR Object Signing and Encryption (COSE over HTTP `application/cose`) (`cose`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CoseSpec<'a> {
    /// COSE tag (`sign1`, `encrypt0`, `mac0`, `sign`, `encrypt`, `mac`).
    pub msgtype: Option<&'a str>,
    /// Negative COSE algorithm magnitude (default `7` for `-7` ES256).
    pub alg: Option<u8>,
    /// CBOR payload bytes (default `"test"`).
    pub payloadbytes: Option<Vec<u8>>,
    /// CBOR signature/tag bytes.
    pub sig: Option<Vec<u8>>,
}

impl<'a> CoseSpec<'a> {
    /// Applies a single parsed `cose` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("alg", FieldVal::U64(v)) => {
                self.alg = Some(u8::try_from(*v).map_err(|_| "alg out of range")?)
            }
            ("payloadbytes", FieldVal::Bytes(v)) => self.payloadbytes = Some(v.clone()),
            ("sig", FieldVal::Bytes(v)) => self.sig = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
