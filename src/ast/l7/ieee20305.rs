//! IEEE 2030.5 (Smart Energy Profile 2.0) (`ieee20305`) Abstract Syntax Tree definitions.
//!
//! Standard: IEEE Std 2030.5-2018 (<https://standards.ieee.org/ieee/2030.5/5897/>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// IEEE 2030.5 (Smart Energy Profile 2.0) (`ieee20305`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ieee20305Spec<'a> {
    /// HTTP method (`method`, range/enum: `GET|POST|PUT|DELETE`).
    pub method: Option<&'a str>,
    /// SEP 2.0 resource path (/dcap, /tm, /edev, /derp) (`uri`, range/enum: `URI`).
    pub uri: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// SEP 2.0 media type (`mediatype`, range/enum: `application/sep+xml|application/sep-exi`).
    pub mediatype: Option<&'a str>,
    /// Short-Form Device Identifier (`sfdi`, range/enum: `12 digits`).
    pub sfdi: Option<&'a str>,
    /// pollRate attribute (seconds) (`pollrate`, range/enum: `0..2^32-1`).
    pub pollrate: Option<u32>,
    /// HTTP status code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// XML payload body (`body`, range/enum: `UTF-8`).
    pub body: Option<&'a str>,
}

impl<'a> Ieee20305Spec<'a> {
    /// Applies a single parsed `ieee20305` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("mediatype", FieldVal::Str(v)) => self.mediatype = Some(*v),
            ("sfdi", FieldVal::Str(v)) => self.sfdi = Some(*v),
            ("pollrate", FieldVal::U64(v)) => {
                self.pollrate = Some(u32::try_from(*v).map_err(|_| "pollrate out of range")?);
            }
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
