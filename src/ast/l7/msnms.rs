//! MSN Messenger Service (MSNP) (`msnms`) Abstract Syntax Tree definitions.
//!
//! Standard: MSNP (Microsoft Notification Protocol). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// MSN Messenger Service (MSNP) (`msnms`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MsnmsSpec<'a> {
    /// 3-letter MSNP command verb (VER, CVR, USR, CHL, PNG, MSG) (`cmd`, range/enum: `3 ASCII`).
    pub cmd: Option<&'a str>,
    /// Transaction ID (`trid`, range/enum: `0..=4294967295`).
    pub trid: Option<u32>,
    /// Space-separated command arguments (`args`, range/enum: `0..=512 ASCII`).
    pub args: Option<&'a str>,
    /// Protocol dialect version (`dialect`, range/enum: `1..=16 ASCII`).
    pub dialect: Option<&'a str>,
    /// Client locale hex (for CVR) (`locale`, range/enum: `1..=16 ASCII`).
    pub locale: Option<&'a str>,
    /// Client OS name (for CVR) (`os`, range/enum: `1..=32 ASCII`).
    pub os: Option<&'a str>,
    /// Optional account identifier (for USR/CVR) (`email`, range/enum: `0..=128 ASCII`).
    pub email: Option<&'a str>,
    /// Auth method (TWN, SSO, MD5) (`authmode`, range/enum: `0..=16 ASCII`).
    pub authmode: Option<&'a str>,
    /// Optional MSG body text (`body`, range/enum: `0..=1024 UTF-8`).
    pub body: Option<&'a str>,
    /// Override full CRLF-terminated line (`raw`, range/enum: `0..=1024 ASCII`).
    pub raw: Option<&'a str>,
}

impl<'a> MsnmsSpec<'a> {
    /// Applies a single parsed `msnms` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("cmd", FieldVal::Str(v)) => self.cmd = Some(*v),
            ("trid", FieldVal::U64(v)) => {
                self.trid = Some(u32::try_from(*v).map_err(|_| "trid out of range")?)
            }
            ("args", FieldVal::Str(v)) => self.args = Some(*v),
            ("dialect", FieldVal::Str(v)) => self.dialect = Some(*v),
            ("locale", FieldVal::Str(v)) => self.locale = Some(*v),
            ("os", FieldVal::Str(v)) => self.os = Some(*v),
            ("email", FieldVal::Str(v)) => self.email = Some(*v),
            ("authmode", FieldVal::Str(v)) => self.authmode = Some(*v),
            ("body", FieldVal::Str(v)) => self.body = Some(*v),
            ("raw", FieldVal::Str(v)) => self.raw = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
