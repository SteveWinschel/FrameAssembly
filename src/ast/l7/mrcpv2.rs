//! Media Resource Control Protocol v2 (`mrcpv2`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6787. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Media Resource Control Protocol v2 (`mrcpv2`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mrcpv2Spec<'a> {
    /// Method STOP (`stop`, range/enum: `bool`).
    pub stop: bool,
    /// Method SPEAK (`speak`, range/enum: `bool`).
    pub speak: bool,
    /// Method RECOGNIZE (`recognize`, range/enum: `bool`).
    pub recognize: bool,
    /// Method DEFINE-GRAMMAR (`definegrammar`, range/enum: `bool`).
    pub definegrammar: bool,
    /// Method GET-PARAMS (`getparams`, range/enum: `bool`).
    pub getparams: bool,
    /// Method SET-PARAMS (`setparams`, range/enum: `bool`).
    pub setparams: bool,
    /// Method BARGE-IN-OCCURRED (`bargein`, range/enum: `bool`).
    pub bargein: bool,
    /// Arbitrary MRCPv2 method token (`method`, range/enum: `ASCII`).
    pub method: Option<&'a str>,
    /// Request-ID integer (`reqid`, range/enum: `1..4294967295`).
    pub reqid: Option<u32>,
    /// Channel-Identifier header value (`channelid`, range/enum: `ASCII`).
    pub channelid: Option<&'a str>,
    /// Optional Content-Type header (`contenttype`, range/enum: `MIME`).
    pub contenttype: Option<&'a str>,
    /// Optional SSML/SRGS/NLSML body (auto Content-Length) (`body`, range/enum: `UTF-8`).
    pub body: Option<&'a str>,
    /// Emit MRCPv2 response status code (`status`, range/enum: `100..699`).
    pub status: Option<u16>,
}

impl<'a> Mrcpv2Spec<'a> {
    /// Applies a single parsed `mrcpv2` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("stop", FieldVal::Flag) => self.stop = true,
            ("speak", FieldVal::Flag) => self.speak = true,
            ("recognize", FieldVal::Flag) => self.recognize = true,
            ("definegrammar", FieldVal::Flag) => self.definegrammar = true,
            ("getparams", FieldVal::Flag) => self.getparams = true,
            ("setparams", FieldVal::Flag) => self.setparams = true,
            ("bargein", FieldVal::Flag) => self.bargein = true,
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("reqid", FieldVal::U64(v)) => {
                self.reqid = Some(u32::try_from(*v).map_err(|_| "reqid out of range")?)
            }
            ("channelid", FieldVal::Str(v)) => self.channelid = Some(*v),
            ("contenttype", FieldVal::Str(v)) => self.contenttype = Some(*v),
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
