//! Open vSwitch Database Management (OVSDB) (`ovsdb`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 7047 (<https://datatracker.ietf.org/doc/html/rfc7047>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Open vSwitch Database Management (OVSDB) (`ovsdb`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OvsdbSpec<'a> {
    /// JSON-RPC id (`rpcid`, range/enum: `0..2^64-1`).
    pub rpcid: Option<u64>,
    /// RFC 7047 RPC method (`method`, range/enum: `list_dbs|get_schema|transact|monitor|monitor_cancel|lock|unlock|echo`).
    pub method: Option<&'a str>,
    /// Database name (`dbname`, range/enum: `ASCII`).
    pub dbname: Option<&'a str>,
    /// JSON params array (`params`, range/enum: `JSON`).
    pub params: Option<&'a str>,
    /// Response result JSON (`result`, range/enum: `JSON`).
    pub result: Option<&'a str>,
    /// Response error JSON (`error`, range/enum: `JSON`).
    pub error: Option<&'a str>,
}

impl<'a> OvsdbSpec<'a> {
    /// Applies a single parsed `ovsdb` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rpcid", FieldVal::U64(v)) => self.rpcid = Some(*v),
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("dbname", FieldVal::Str(v)) => self.dbname = Some(*v),
            ("params", FieldVal::Str(v)) => self.params = Some(*v),
            ("result", FieldVal::Str(v)) => self.result = Some(*v),
            ("error", FieldVal::Str(v)) => self.error = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
