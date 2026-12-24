//! HL7 FHIR R4 REST API (`fhir`) Abstract Syntax Tree definitions.
//!
//! Standard: HL7 FHIR R4 Specification (<https://hl7.org/fhir/R4/http.html>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// HL7 FHIR R4 REST API (`fhir`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FhirSpec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST|PUT|PATCH|DELETE`).
    pub method: Option<&'a str>,
    /// FHIR resource type (`resource`, range/enum: `ASCII`).
    pub resource: Option<&'a str>,
    /// FHIR logical resource ID (`resourceid`, range/enum: `ASCII`).
    pub resourceid: Option<&'a str>,
    /// MIME format (`format`, range/enum: `application/fhir+json|application/fhir+xml`).
    pub format: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// FHIR resource body (`body`, range/enum: `JSON/XML`).
    pub body: Option<&'a str>,
}

impl<'a> FhirSpec<'a> {
    /// Applies a single parsed `fhir` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("resource", FieldVal::Str(v)) => self.resource = Some(*v),
            ("resourceid", FieldVal::Str(v)) => self.resourceid = Some(*v),
            ("format", FieldVal::Str(v)) => self.format = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
