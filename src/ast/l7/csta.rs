//! ECMA-269/323/354 CSTA XML over TCP (`csta`) Abstract Syntax Tree definitions.
//!
//! Standard: ECMA-354 / ECMA-323 (<https://www.ecma-international.org/publications-and-standards/standards/ecma-354/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// ECMA-269/323/354 CSTA XML over TCP (`csta`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CstaSpec<'a> {
    /// ECMA-354 framing version (`cstaversion`, range/enum: `0..=2`).
    pub cstaversion: Option<u16>,
    /// 4-byte ASCII invoke ID (`invokeid`, range/enum: `4 bytes`).
    pub invokeid: Option<&'a str>,
    /// CSTA XML payload (`xmlbody`, range/enum: `XML`).
    pub xmlbody: Option<&'a str>,
}

impl<'a> CstaSpec<'a> {
    /// Applies a single parsed `csta` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cstaversion", FieldVal::U64(v)) => {
                self.cstaversion = Some(u16::try_from(*v).map_err(|_| "cstaversion out of range")?);
            }
            ("invokeid", FieldVal::Str(v)) => self.invokeid = Some(*v),
            ("xmlbody", FieldVal::Str(v)) => self.xmlbody = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
