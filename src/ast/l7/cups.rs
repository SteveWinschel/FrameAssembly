//! CUPS Browsing Protocol (`cups`) Abstract Syntax Tree definitions.
//!
//! Standard: CUPS Browsing Protocol (IANA UDP 631). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// CUPS Browsing Protocol (`cups`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CupsSpec<'a> {
    /// CUPS printer type bitmask (hex field 1) (`ptype`, range/enum: `0..=16777215`).
    pub ptype: Option<u32>,
    /// Printer state (3=idle, 4=processing, 5=stopped) (`state`, range/enum: `3..=5`).
    pub state: Option<u8>,
    /// Advertised printer URI (`uri`, range/enum: `1..255 ASCII chars`).
    pub uri: Option<&'a str>,
    /// Quoted printer location string (`location`, range/enum: `0..127 UTF-8 chars`).
    pub location: Option<&'a str>,
    /// Quoted printer description/info string (`info`, range/enum: `0..127 UTF-8 chars`).
    pub info: Option<&'a str>,
    /// Quoted printer make-and-model string (`makemodel`, range/enum: `0..127 UTF-8 chars`).
    pub makemodel: Option<&'a str>,
    /// Optional lease-duration attribute (`lease`, range/enum: `0..=86400`).
    pub lease: Option<u32>,
    /// Optional active job-count attribute (`jobcount`, range/enum: `0..=65535`).
    pub jobcount: Option<u32>,
    /// Optional accepting-jobs state (`accepting`, range/enum: `true|false`).
    pub accepting: Option<bool>,
    /// Optional printer-is-shared bit (`shared`, range/enum: `true|false`).
    pub shared: Option<bool>,
}

impl<'a> CupsSpec<'a> {
    /// Applies a single parsed `cups` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("ptype", FieldVal::U64(v)) => {
                self.ptype = Some(u32::try_from(*v).map_err(|_| "ptype out of range")?)
            }
            ("state", FieldVal::U64(v)) => {
                self.state = Some(u8::try_from(*v).map_err(|_| "state out of range")?)
            }
            ("uri", FieldVal::Str(v)) => self.uri = Some(*v),
            ("location", FieldVal::Str(v)) => self.location = Some(*v),
            ("info", FieldVal::Str(v)) => self.info = Some(*v),
            ("makemodel", FieldVal::Str(v)) => self.makemodel = Some(*v),
            ("lease", FieldVal::U64(v)) => {
                self.lease = Some(u32::try_from(*v).map_err(|_| "lease out of range")?)
            }
            ("jobcount", FieldVal::U64(v)) => {
                self.jobcount = Some(u32::try_from(*v).map_err(|_| "jobcount out of range")?)
            }
            ("accepting", FieldVal::Bool(v)) => self.accepting = Some(*v),
            ("accepting", FieldVal::Flag) => self.accepting = Some(true),
            ("shared", FieldVal::Bool(v)) => self.shared = Some(*v),
            ("shared", FieldVal::Flag) => self.shared = Some(true),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
