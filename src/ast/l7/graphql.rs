//! GraphQL over HTTP (`graphql`) Abstract Syntax Tree definitions.
//!
//! Standard: GraphQL over HTTP Spec (<https://graphql.github.io/graphql-over-http/draft/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// GraphQL over HTTP (`graphql`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GraphqlSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST`).
    pub method: Option<&'a str>,
    /// GraphQL endpoint path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// GraphQL query document (`query`, range/enum: `UTF-8`).
    pub query: Option<&'a str>,
    /// operationName field (`opname`, range/enum: `ASCII`).
    pub opname: Option<&'a str>,
    /// variables JSON object (`variables`, range/enum: `JSON`).
    pub variables: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// Full JSON body override (`body`, range/enum: `JSON`).
    pub body: Option<&'a str>,
}

impl<'a> GraphqlSpec<'a> {
    /// Applies a single parsed `graphql` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("query", FieldVal::Str(v)) => self.query = Some(*v),
            ("opname", FieldVal::Str(v)) => self.opname = Some(*v),
            ("variables", FieldVal::Str(v)) => self.variables = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
