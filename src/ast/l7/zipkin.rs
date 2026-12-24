//! Zipkin HTTP v2 JSON Spans (`zipkin`) Abstract Syntax Tree definitions.
//!
//! Standard: Zipkin API v2 OpenAPI Spec (<https://zipkin.io/zipkin-api/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Zipkin HTTP v2 JSON Spans (`zipkin`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ZipkinSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST`).
    pub method: Option<&'a str>,
    /// Zipkin v2 endpoint (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// Span traceId (`traceid`, range/enum: `16|32 hex`).
    pub traceid: Option<&'a str>,
    /// Span id (`spanid`, range/enum: `16 hex`).
    pub spanid: Option<&'a str>,
    /// Optional parentId (`parentid`, range/enum: `16 hex`).
    pub parentid: Option<&'a str>,
    /// Span name (`spanname`, range/enum: `UTF-8`).
    pub spanname: Option<&'a str>,
    /// localEndpoint.serviceName (`service`, range/enum: `UTF-8`).
    pub service: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// Raw JSON array override (`body`, range/enum: `JSON`).
    pub body: Option<&'a str>,
}

impl<'a> ZipkinSpec<'a> {
    /// Applies a single parsed `zipkin` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("traceid", FieldVal::Str(v)) => self.traceid = Some(*v),
            ("spanid", FieldVal::Str(v)) => self.spanid = Some(*v),
            ("parentid", FieldVal::Str(v)) => self.parentid = Some(*v),
            ("spanname", FieldVal::Str(v)) => self.spanname = Some(*v),
            ("service", FieldVal::Str(v)) => self.service = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
