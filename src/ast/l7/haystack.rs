//! Project Haystack 4 HTTP API (`haystack`) Abstract Syntax Tree definitions.
//!
//! Standard: Project Haystack 4 Spec (<https://project-haystack.org/doc/docHaystack/HttpApi>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Project Haystack 4 HTTP API (`haystack`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HaystackSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST`).
    pub method: Option<&'a str>,
    /// Haystack API operation (`op`, range/enum: `about|ops|read|hisRead|pointWrite|invokeAction`).
    pub op: Option<&'a str>,
    /// HTTP endpoint path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// Zinc grid version (`hver`, range/enum: `2.0|3.0`).
    pub hver: Option<&'a str>,
    /// Haystack filter expression (`expr`, range/enum: `UTF-8`).
    pub expr: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// Raw Zinc grid override (`zincbody`, range/enum: `UTF-8`).
    pub zincbody: Option<&'a str>,
}

impl<'a> HaystackSpec<'a> {
    /// Applies a single parsed `haystack` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("op", FieldVal::Str(v)) => self.op = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("hver", FieldVal::Str(v)) => self.hver = Some(*v),
            ("expr", FieldVal::Str(v)) => self.expr = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("zincbody", FieldVal::Str(v)) => self.zincbody = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
