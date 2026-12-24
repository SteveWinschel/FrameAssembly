//! RFC 9292 Binary Representation of HTTP Messages (BHTTP over HTTP `message/bhttp`) (`bhttp`) Abstract Syntax Tree definitions.

use crate::ast::field_bag::FieldVal;

/// RFC 9292 Binary Representation of HTTP Messages (BHTTP over HTTP `message/bhttp`) (`bhttp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BhttpSpec<'a> {
    /// Use indeterminate-length framing (`0x02`/`0x03`).
    pub indeterminate: Option<bool>,
    /// Emit response framing (`0x01`/`0x03`) instead of request.
    pub response: Option<bool>,
    /// HTTP method (default `"GET"`).
    pub method: Option<&'a str>,
    /// URI scheme (default `"https"`).
    pub scheme: Option<&'a str>,
    /// URI authority (default `"example.com"`).
    pub authority: Option<&'a str>,
    /// URI path (default `"/hello.txt"`).
    pub path: Option<&'a str>,
    /// HTTP response status code (default `200`).
    pub status: Option<u16>,
}

impl<'a> BhttpSpec<'a> {
    /// Applies a single parsed `bhttp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("indeterminate", FieldVal::Bool(v)) => self.indeterminate = Some(*v),
            ("indeterminate", FieldVal::Flag) => self.indeterminate = Some(true),
            ("response", FieldVal::Bool(v)) => self.response = Some(*v),
            ("response", FieldVal::Flag) => self.response = Some(true),
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("scheme", FieldVal::Str(v)) => self.scheme = Some(*v),
            ("authority", FieldVal::Str(v)) => self.authority = Some(*v),
            ("path", FieldVal::Str(v)) => self.path = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
