//! GSMA SGP.22 v2.x Consumer eSIM RSP (HTTP JSON ES9+) (`sgp22`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;

/// GSMA SGP.22 v2.x Consumer eSIM RSP (HTTP JSON ES9+) (`sgp22`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sgp22Spec<'a> {
    /// ES9+ HTTP path.
    pub endpoint: Option<&'a str>,
    /// SM-DP+ hostname.
    pub smdp: Option<&'a str>,
    /// X-Admin-Protocol header.
    pub adminproto: Option<&'a str>,
    /// Base64 euiccChallenge.
    pub challenge: Option<&'a str>,
    /// Base64 EUICCInfo1.
    pub euiccinfo1: Option<&'a str>,
}

impl<'a> Sgp22Spec<'a> {
    /// Applies a single parsed `sgp22` modifier onto this specification.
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
