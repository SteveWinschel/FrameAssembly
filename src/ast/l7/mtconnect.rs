//! MTConnect Manufacturing Telemetry (`mtconnect`) Abstract Syntax Tree definitions.
//!
//! Standard: MTConnect Standard v2.x (<https://www.mtconnect.org/specifications>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// MTConnect Manufacturing Telemetry (`mtconnect`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MtconnectSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET`).
    pub method: Option<&'a str>,
    /// MTConnect REST endpoint (`endpoint`, range/enum: `probe|current|sample|asset`).
    pub endpoint: Option<&'a str>,
    /// Optional path filter query parameter (`path`, range/enum: `XPath`).
    pub path: Option<&'a str>,
    /// Optional sample 'from' sequence (`fromseq`, range/enum: `0..2^64-1`).
    pub fromseq: Option<u64>,
    /// Optional sample 'count' limit (`count`, range/enum: `0..2^32-1`).
    pub count: Option<u32>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// MTConnect Header instanceId (`instanceid`, range/enum: `0..2^64-1`).
    pub instanceid: Option<u64>,
    /// MTConnect agent sender string (`sender`, range/enum: `ASCII`).
    pub sender: Option<&'a str>,
    /// HTTP response status (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// MTConnect XML document (`body`, range/enum: `UTF-8`).
    pub body: Option<&'a str>,
}

impl<'a> MtconnectSpec<'a> {
    /// Applies a single parsed `mtconnect` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("endpoint", FieldVal::Str(v)) => self.endpoint = Some(*v),
            ("path", FieldVal::Str(v)) => self.path = Some(*v),
            ("fromseq", FieldVal::U64(v)) => self.fromseq = Some(*v),
            ("count", FieldVal::U64(v)) => {
                self.count = Some(u32::try_from(*v).map_err(|_| "count out of range")?);
            }
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("instanceid", FieldVal::U64(v)) => self.instanceid = Some(*v),
            ("sender", FieldVal::Str(v)) => self.sender = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
