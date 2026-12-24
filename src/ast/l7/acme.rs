//! ACME Certificate Automation (`acme`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8555 (<https://datatracker.ietf.org/doc/html/rfc8555>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// ACME Certificate Automation (`acme`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AcmeSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST|HEAD`).
    pub method: Option<&'a str>,
    /// ACME endpoint (`endpoint`, range/enum: `directory|new-nonce|new-account|new-order|chall|cert`).
    pub endpoint: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// Replay-Nonce header (`nonce`, range/enum: `ASCII`).
    pub nonce: Option<&'a str>,
    /// JWS alg hint (`alg`, range/enum: `ES256|RS256`).
    pub alg: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// JWS JSON body override (`jwsbody`, range/enum: `JSON`).
    pub jwsbody: Option<&'a str>,
}

impl<'a> AcmeSpec<'a> {
    /// Applies a single parsed `acme` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("endpoint", FieldVal::Str(v)) => self.endpoint = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("nonce", FieldVal::Str(v)) => self.nonce = Some(*v),
            ("alg", FieldVal::Str(v)) => self.alg = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("jwsbody", FieldVal::Str(v)) => self.jwsbody = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
