//! OpenPGP HTTP Keyserver Protocol (HKP) (`hkp`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-shaw-openpgp-hkp-00 (<https://datatracker.ietf.org/doc/html/draft-shaw-openpgp-hkp-00>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// OpenPGP HTTP Keyserver Protocol (HKP) (`hkp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HkpSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST`).
    pub method: Option<&'a str>,
    /// HKP operation (`op`, range/enum: `get|index|vindex|add`).
    pub op: Option<&'a str>,
    /// Key fingerprint/ID/email query (`search`, range/enum: `ASCII`).
    pub search: Option<&'a str>,
    /// HKP options parameter (`options`, range/enum: `mr|nm`).
    pub options: Option<&'a str>,
    /// Include fingerprint=on (`fingerprint`, range/enum: `true|false`).
    pub fingerprint: Option<bool>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// HTTP response status (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// ASCII-armored OpenPGP key block (`keytext`, range/enum: `UTF-8`).
    pub keytext: Option<&'a str>,
}

impl<'a> HkpSpec<'a> {
    /// Applies a single parsed `hkp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("op", FieldVal::Str(v)) => self.op = Some(*v),
            ("search", FieldVal::Str(v)) => self.search = Some(*v),
            ("options", FieldVal::Str(v)) => self.options = Some(*v),
            ("fingerprint", FieldVal::Bool(v)) => self.fingerprint = Some(*v),
            ("fingerprint", FieldVal::Flag) => self.fingerprint = Some(true),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("keytext", FieldVal::Str(v)) => self.keytext = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
