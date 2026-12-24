//! Internet Printing Protocol (IPP v2.0) (`ipp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 8010 / RFC 8011 (IPP over HTTP, IANA TCP 631). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Internet Printing Protocol (IPP v2.0) (`ipp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IppSpec<'a> {
    /// IPP major version byte (`ippmajor`, range/enum: `1..=2`).
    pub ippmajor: Option<u8>,
    /// IPP minor version byte (`ippminor`, range/enum: `0..=2`).
    pub ippminor: Option<u8>,
    /// IPP operation-id (0x0002=Print-Job, 0x0004=Validate-Job, 0x0008=Cancel-Job, 0x000A=Get-Jobs, 0x000B=Get-Printer-Attributes) (`opid`, range/enum: `0x0000..=0x40FF`).
    pub opid: Option<u16>,
    /// IPP request-id (`reqid`, range/enum: `1..=2147483647`).
    pub reqid: Option<u32>,
    /// attributes-charset operation attribute (`charset`, range/enum: `utf-8|us-ascii|iso-8859-1`).
    pub charset: Option<&'a str>,
    /// attributes-natural-language operation attribute (`lang`, range/enum: `en|en-us|de|fr|ja`).
    pub lang: Option<&'a str>,
    /// printer-uri attribute (`printeruri`, range/enum: `1..255 ASCII chars`).
    pub printeruri: Option<&'a str>,
    /// Optional job-name attribute (`jobname`, range/enum: `0..127 UTF-8 chars`).
    pub jobname: Option<&'a str>,
    /// Optional requesting-user-name attribute (`username`, range/enum: `0..127 UTF-8 chars`).
    pub username: Option<&'a str>,
    /// HTTP POST request target path (`path`, range/enum: `1..128 ASCII chars`).
    pub path: Option<&'a str>,
    /// HTTP Host header value (renamed from host to avoid structural keyword) (`targethost`, range/enum: `1..128 ASCII chars`).
    pub targethost: Option<&'a str>,
    /// Optional document-format MIME type (e.g., application/pdf) (`docformat`, range/enum: `0..64 ASCII chars`).
    pub docformat: Option<&'a str>,
}

impl<'a> IppSpec<'a> {
    /// Applies a single parsed `ipp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ippmajor", FieldVal::U64(v)) => {
                self.ippmajor = Some(u8::try_from(*v).map_err(|_| "ippmajor out of range")?)
            }
            ("ippminor", FieldVal::U64(v)) => {
                self.ippminor = Some(u8::try_from(*v).map_err(|_| "ippminor out of range")?)
            }
            ("opid", FieldVal::U64(v)) => {
                self.opid = Some(u16::try_from(*v).map_err(|_| "opid out of range")?)
            }
            ("reqid", FieldVal::U64(v)) => {
                self.reqid = Some(u32::try_from(*v).map_err(|_| "reqid out of range")?)
            }
            ("charset", FieldVal::Str(v)) => self.charset = Some(*v),
            ("lang", FieldVal::Str(v)) => self.lang = Some(*v),
            ("printeruri", FieldVal::Str(v)) => self.printeruri = Some(*v),
            ("jobname", FieldVal::Str(v)) => self.jobname = Some(*v),
            ("username", FieldVal::Str(v)) => self.username = Some(*v),
            ("path", FieldVal::Str(v)) => self.path = Some(*v),
            ("targethost", FieldVal::Str(v)) => self.targethost = Some(*v),
            ("docformat", FieldVal::Str(v)) => self.docformat = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
