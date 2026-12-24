//! Gopher+ Extension Protocol (`gopherplus`) Abstract Syntax Tree definitions.
//!
//! Standard: Gopher+ Specification (<https://gopherproxy.meulie.net/gopher.floodgap.com/0/gopher/tech/Gopher+>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Gopher+ Extension Protocol (`gopherplus`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GopherplusSpec<'a> {
    /// Gopher selector string (`selector`, range/enum: `0..1024 bytes`).
    pub selector: Option<&'a str>,
    /// Optional tab-separated search query (`search`, range/enum: `0..256 bytes`).
    pub search: Option<&'a str>,
    /// Gopher+ request type flag (`plusflag`, range/enum: `+|$|!`).
    pub plusflag: Option<&'a str>,
    /// Item type character (`itemtype`, range/enum: `0..+gI`).
    pub itemtype: Option<&'a str>,
    /// Display string (`display`, range/enum: `0..256 bytes`).
    pub display: Option<&'a str>,
    /// Item target host (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// Item target port (`portnum`, range/enum: `1..=65535`).
    pub portnum: Option<u16>,
    /// +ADMIN email/name (`admin`, range/enum: `0..256 bytes`).
    pub admin: Option<&'a str>,
    /// +VIEWS MIME type line (`views`, range/enum: `0..256 bytes`).
    pub views: Option<&'a str>,
    /// Returned attribute or content block (`body`, range/enum: `0..8192 bytes`).
    pub body: Option<&'a str>,
}

impl<'a> GopherplusSpec<'a> {
    /// Applies a single parsed `gopherplus` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("selector", FieldVal::Str(v)) => self.selector = Some(*v),
            ("search", FieldVal::Str(v)) => self.search = Some(*v),
            ("plusflag", FieldVal::Str(v)) => self.plusflag = Some(*v),
            ("itemtype", FieldVal::Str(v)) => self.itemtype = Some(*v),
            ("display", FieldVal::Str(v)) => self.display = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("portnum", FieldVal::U64(v)) => {
                self.portnum = Some(u16::try_from(*v).map_err(|_| "portnum out of range")?);
            }
            ("admin", FieldVal::Str(v)) => self.admin = Some(*v),
            ("views", FieldVal::Str(v)) => self.views = Some(*v),
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
