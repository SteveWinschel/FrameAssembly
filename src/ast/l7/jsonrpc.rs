//! JSON-RPC 2.0 over HTTP (`jsonrpc`) Abstract Syntax Tree definitions.
//!
//! Standard: JSON-RPC 2.0 Specification (<https://www.jsonrpc.org/specification>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// JSON-RPC 2.0 over HTTP (`jsonrpc`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct JsonrpcSpec<'a> {
    /// JSON-RPC version field (`rpcver`, range/enum: `2.0`).
    pub rpcver: Option<&'a str>,
    /// RPC method name (`method`, range/enum: `ASCII`).
    pub method: Option<&'a str>,
    /// JSON params array/object (`params`, range/enum: `JSON`).
    pub params: Option<&'a str>,
    /// Request ID (`rpcid`, range/enum: `0..2^64-1`).
    pub rpcid: Option<u64>,
    /// Response result JSON (`result`, range/enum: `JSON`).
    pub result: Option<&'a str>,
    /// JSON-RPC error code (`errcode`, range/enum: `-32768..=0`).
    pub errcode: Option<i32>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// HTTP path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
}

impl<'a> JsonrpcSpec<'a> {
    /// Applies a single parsed `jsonrpc` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rpcver", FieldVal::Str(v)) => self.rpcver = Some(*v),
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("params", FieldVal::Str(v)) => self.params = Some(*v),
            ("rpcid", FieldVal::U64(v)) => self.rpcid = Some(*v),
            ("result", FieldVal::Str(v)) => self.result = Some(*v),
            ("errcode", FieldVal::I64(v)) => {
                self.errcode = Some(i32::try_from(*v).map_err(|_| "errcode out of range")?);
            }
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
