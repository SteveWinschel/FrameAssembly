//! OpenTelemetry Protocol (OTLP/HTTP) (`otlp`) Abstract Syntax Tree definitions.
//!
//! Standard: OpenTelemetry OTLP Specification (<https://opentelemetry.io/docs/specs/otlp/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// OpenTelemetry Protocol (OTLP/HTTP) (`otlp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OtlpSpec<'a> {
    /// OTLP signal endpoint (`signal`, range/enum: `traces|metrics|logs`).
    pub signal: Option<&'a str>,
    /// HTTP method (`method`, range/enum: `POST`).
    pub method: Option<&'a str>,
    /// OTLP HTTP path (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// Payload media type (`contenttype`, range/enum: `application/json|application/x-protobuf`).
    pub contenttype: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// Optional trace ID (`traceid`, range/enum: `32 hex chars`).
    pub traceid: Option<&'a str>,
    /// Optional span ID (`spanid`, range/enum: `16 hex chars`).
    pub spanid: Option<&'a str>,
    /// Optional span name (`spanname`, range/enum: `UTF-8`).
    pub spanname: Option<&'a str>,
    /// OTLP payload body (`body`, range/enum: `JSON/hex`).
    pub body: Option<&'a str>,
}

impl<'a> OtlpSpec<'a> {
    /// Applies a single parsed `otlp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("signal", FieldVal::Str(v)) => self.signal = Some(*v),
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("contenttype", FieldVal::Str(v)) => self.contenttype = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("traceid", FieldVal::Str(v)) => self.traceid = Some(*v),
            ("spanid", FieldVal::Str(v)) => self.spanid = Some(*v),
            ("spanname", FieldVal::Str(v)) => self.spanname = Some(*v),
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
