//! Stratum v1 Mining JSON-RPC (`stratumv1`) Abstract Syntax Tree definitions.
//!
//! Standard: Stratum v1 Protocol Spec (<https://en.bitcoin.it/wiki/Stratum_mining_protocol>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Stratum v1 Mining JSON-RPC (`stratumv1`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Stratumv1Spec<'a> {
    /// JSON-RPC id (`rpcid`, range/enum: `0..2^64-1`).
    pub rpcid: Option<u64>,
    /// Stratum method (`method`, range/enum: `mining.subscribe|mining.authorize|mining.submit|mining.notify|mining.set_difficulty`).
    pub method: Option<&'a str>,
    /// Worker username (`worker`, range/enum: `UTF-8`).
    pub worker: Option<&'a str>,
    /// Job ID (`jobid`, range/enum: `ASCII`).
    pub jobid: Option<&'a str>,
    /// Client agent string (`useragent`, range/enum: `ASCII`).
    pub useragent: Option<&'a str>,
    /// JSON params array (`params`, range/enum: `JSON`).
    pub params: Option<&'a str>,
    /// Response result JSON (`result`, range/enum: `JSON`).
    pub result: Option<&'a str>,
}

impl<'a> Stratumv1Spec<'a> {
    /// Applies a single parsed `stratumv1` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rpcid", FieldVal::U64(v)) => self.rpcid = Some(*v),
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("worker", FieldVal::Str(v)) => self.worker = Some(*v),
            ("jobid", FieldVal::Str(v)) => self.jobid = Some(*v),
            ("useragent", FieldVal::Str(v)) => self.useragent = Some(*v),
            ("params", FieldVal::Str(v)) => self.params = Some(*v),
            ("result", FieldVal::Str(v)) => self.result = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
