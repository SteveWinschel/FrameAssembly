//! ICQ Classic UDP Protocol (`icq`) Abstract Syntax Tree definitions.
//!
//! Standard: Mirabilis ICQ v5 UDP Protocol (UDP 4000). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// ICQ Classic UDP Protocol (`icq`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IcqSpec<'a> {
    /// ICQ UDP protocol version (LE) (`icqver`, range/enum: `2|3|4|5`).
    pub icqver: Option<u16>,
    /// Header zero/checkcode field (`icqzero`, range/enum: `0..4294967295`).
    pub icqzero: Option<u32>,
    /// Client UIN (`uin`, range/enum: `0..4294967295`).
    pub uin: Option<u32>,
    /// Client session identifier (`sessionid`, range/enum: `0..4294967295`).
    pub sessionid: Option<u32>,
    /// ICQ command code (e.g., 1000=CMD_LOGIN, 1070=CMD_KEEP_ALIVE) (`icqcmd`, range/enum: `0..65535`).
    pub icqcmd: Option<u16>,
    /// Sequence number 1 (`icqseq1`, range/enum: `0..65535`).
    pub icqseq1: Option<u16>,
    /// Sequence number 2 (`icqseq2`, range/enum: `0..65535`).
    pub icqseq2: Option<u16>,
    /// v5 obfuscation checkcode (`checkcode`, range/enum: `0..4294967295`).
    pub checkcode: Option<u32>,
    /// Advertised peer listening port (`clientport`, range/enum: `0..65535`).
    pub clientport: Option<u32>,
    /// Password string (CMD_LOGIN) (`password`, range/enum: `utf8`).
    pub password: Option<&'a str>,
    /// User online status bitmask (`status`, range/enum: `0..4294967295`).
    pub status: Option<u32>,
    /// Message payload text (`msgtext`, range/enum: `utf8`).
    pub msgtext: Option<&'a str>,
}

impl<'a> IcqSpec<'a> {
    /// Applies a single parsed `icq` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("icqver", FieldVal::U64(v)) => {
                self.icqver = Some(u16::try_from(*v).map_err(|_| "icqver out of range")?)
            }
            ("icqzero", FieldVal::U64(v)) => {
                self.icqzero = Some(u32::try_from(*v).map_err(|_| "icqzero out of range")?)
            }
            ("uin", FieldVal::U64(v)) => {
                self.uin = Some(u32::try_from(*v).map_err(|_| "uin out of range")?)
            }
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u32::try_from(*v).map_err(|_| "sessionid out of range")?)
            }
            ("icqcmd", FieldVal::U64(v)) => {
                self.icqcmd = Some(u16::try_from(*v).map_err(|_| "icqcmd out of range")?)
            }
            ("icqseq1", FieldVal::U64(v)) => {
                self.icqseq1 = Some(u16::try_from(*v).map_err(|_| "icqseq1 out of range")?)
            }
            ("icqseq2", FieldVal::U64(v)) => {
                self.icqseq2 = Some(u16::try_from(*v).map_err(|_| "icqseq2 out of range")?)
            }
            ("checkcode", FieldVal::U64(v)) => {
                self.checkcode = Some(u32::try_from(*v).map_err(|_| "checkcode out of range")?)
            }
            ("clientport", FieldVal::U64(v)) => {
                self.clientport = Some(u32::try_from(*v).map_err(|_| "clientport out of range")?)
            }
            ("password", FieldVal::Str(v)) => self.password = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u32::try_from(*v).map_err(|_| "status out of range")?)
            }
            ("msgtext", FieldVal::Str(v)) => self.msgtext = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
