//! GSMA SGP.32 v3.x IoT eSIM RSP (HTTP JSON ES9+/ESipa) (`sgp32`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;

/// GSMA SGP.32 v3.x IoT eSIM RSP (HTTP JSON ES9+/ESipa) (`sgp32`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sgp32Spec<'a> {
    /// ES9+/ESipa HTTP path.
    pub endpoint: Option<&'a str>,
    /// SM-DP+ / eIM hostname.
    pub smdp: Option<&'a str>,
    /// X-Admin-Protocol header.
    pub adminproto: Option<&'a str>,
    /// Base64 euiccChallenge.
    pub challenge: Option<&'a str>,
    /// Base64 EUICCInfo1.
    pub euiccinfo1: Option<&'a str>,
}

impl<'a> Sgp32Spec<'a> {
    /// Applies a single parsed `sgp32` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("endpoint", FieldVal::Str(v)) => self.endpoint = Some(*v),
            ("smdp", FieldVal::Str(v)) => self.smdp = Some(*v),
            ("adminproto", FieldVal::Str(v)) => self.adminproto = Some(*v),
            ("challenge", FieldVal::Str(v)) => self.challenge = Some(*v),
            ("euiccinfo1", FieldVal::Str(v)) => self.euiccinfo1 = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
