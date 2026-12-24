//! XML-RPC over HTTP (`xmlrpc`) Abstract Syntax Tree definitions.
//!
//! Standard: XML-RPC Specification (<http://xmlrpc.com/spec.md>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// XML-RPC over HTTP (`xmlrpc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct XmlrpcSpec<'a> {
    /// HTTP method (`method`, range/enum: `POST`).
    pub method: Option<&'a str>,
    /// HTTP endpoint path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// XML-RPC methodName (`rpcname`, range/enum: `ASCII`).
    pub rpcname: Option<&'a str>,
    /// Emit methodResponse instead of methodCall (`isresp`, range/enum: `true|false`).
    pub isresp: Option<bool>,
    /// XML params fragment (`params`, range/enum: `XML`).
    pub params: Option<&'a str>,
    /// Fault code (`faultcode`, range/enum: `-2^31..2^31-1`).
    pub faultcode: Option<i32>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
}

impl<'a> XmlrpcSpec<'a> {
    /// Applies a single parsed `xmlrpc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("rpcname", FieldVal::Str(v)) => self.rpcname = Some(*v),
            ("isresp", FieldVal::Bool(v)) => self.isresp = Some(*v),
            ("isresp", FieldVal::Flag) => self.isresp = Some(true),
            ("params", FieldVal::Str(v)) => self.params = Some(*v),
            ("faultcode", FieldVal::I64(v)) => {
                self.faultcode = Some(i32::try_from(*v).map_err(|_| "faultcode out of range")?);
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
