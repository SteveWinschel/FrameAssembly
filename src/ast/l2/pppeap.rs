//! EAP over PPP (`pppeap`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 3748. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// EAP over PPP (`pppeap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PppeapSpec {
    /// PPPoE Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// EAP Code (Request=1, Response=2, Success=3, Failure=4) (`code`, range/enum: `1..4`).
    pub code: Option<u8>,
    /// EAP Identifier (`ident`, range/enum: `0..255`).
    pub ident: Option<u8>,
    /// EAP Type (Identity=1, MD5=4, TLS=13, PEAP=25) (`eaptype`, range/enum: `0..255`).
    pub eaptype: Option<u8>,
    /// EAP Type-Data payload (`typedata`, range/enum: `0..1450B`).
    pub typedata: Option<Vec<u8>>,
}

impl<'a> PppeapSpec {
    /// Applies a single parsed `pppeap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?);
            }
            ("code", FieldVal::U64(v)) => {
                self.code = Some(u8::try_from(*v).map_err(|_| "code out of range")?);
            }
            ("ident", FieldVal::U64(v)) => {
                self.ident = Some(u8::try_from(*v).map_err(|_| "ident out of range")?);
            }
            ("eaptype", FieldVal::U64(v)) => {
                self.eaptype = Some(u8::try_from(*v).map_err(|_| "eaptype out of range")?);
            }
            ("typedata", FieldVal::Bytes(v)) => self.typedata = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
