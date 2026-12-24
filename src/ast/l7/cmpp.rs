//! China Mobile Point-to-Point SMS Protocol (CMPP) (`cmpp`) Abstract Syntax Tree definitions.
//!
//! Standard: China Mobile CMPP v2.0/v3.0 (TCP 7890). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// China Mobile Point-to-Point SMS Protocol (CMPP) (`cmpp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CmppSpec<'a> {
    /// Total message length (`totallen`, range/enum: `12..65535`).
    pub totallen: Option<u32>,
    /// Command ID (1=Connect, 2=Terminate, 4=Submit, 5=Deliver, 8=ActiveTest) (`commandid`, range/enum: `1..0x80000009`).
    pub commandid: Option<u32>,
    /// Shorthand for CMPP_CONNECT (1) (`connect`, range/enum: `bool`).
    pub connect: Option<bool>,
    /// Shorthand for CMPP_SUBMIT (4) (`submit`, range/enum: `bool`).
    pub submit: Option<bool>,
    /// Shorthand for CMPP_DELIVER (5) (`deliver`, range/enum: `bool`).
    pub deliver: Option<bool>,
    /// Shorthand for CMPP_ACTIVE_TEST (8) (`activetest`, range/enum: `bool`).
    pub activetest: Option<bool>,
    /// Shorthand for CMPP_TERMINATE (2) (`terminate`, range/enum: `bool`).
    pub terminate: Option<bool>,
    /// Sequence ID (`seqid`, range/enum: `0..4294967295`).
    pub seqid: Option<u32>,
    /// Source_Addr SP ID (`srcaddr`, range/enum: `ASCII`).
    pub srcaddr: Option<&'a str>,
    /// CMPP version (0x20=v2.0, 0x30=v3.0) (`version`, range/enum: `0..255`).
    pub version: Option<u8>,
    /// Service_Id (`serviceid`, range/enum: `ASCII`).
    pub serviceid: Option<&'a str>,
    /// SMS body content (`content`, range/enum: `UTF-8`).
    pub content: Option<&'a str>,
}

impl<'a> CmppSpec<'a> {
    /// Applies a single parsed `cmpp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("totallen", FieldVal::U64(v)) => {
                self.totallen = Some(u32::try_from(*v).map_err(|_| "totallen out of range")?)
            }
            ("commandid", FieldVal::U64(v)) => {
                self.commandid = Some(u32::try_from(*v).map_err(|_| "commandid out of range")?)
            }
            ("connect", FieldVal::Bool(v)) => self.connect = Some(*v),
            ("connect", FieldVal::Flag) => self.connect = Some(true),
            ("submit", FieldVal::Bool(v)) => self.submit = Some(*v),
            ("submit", FieldVal::Flag) => self.submit = Some(true),
            ("deliver", FieldVal::Bool(v)) => self.deliver = Some(*v),
            ("deliver", FieldVal::Flag) => self.deliver = Some(true),
            ("activetest", FieldVal::Bool(v)) => self.activetest = Some(*v),
            ("activetest", FieldVal::Flag) => self.activetest = Some(true),
            ("terminate", FieldVal::Bool(v)) => self.terminate = Some(*v),
            ("terminate", FieldVal::Flag) => self.terminate = Some(true),
            ("seqid", FieldVal::U64(v)) => {
                self.seqid = Some(u32::try_from(*v).map_err(|_| "seqid out of range")?)
            }
            ("srcaddr", FieldVal::Str(v)) => self.srcaddr = Some(*v),
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("serviceid", FieldVal::Str(v)) => self.serviceid = Some(*v),
            ("content", FieldVal::Str(v)) => self.content = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
