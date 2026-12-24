//! Nokia CIMD SMSC Protocol (`cimd`) Abstract Syntax Tree definitions.
//!
//! Standard: Nokia CIMD 2.0. Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Nokia CIMD SMSC Protocol (`cimd`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CimdSpec<'a> {
    /// Operation code 01 (Login) (`login`, range/enum: `bool`).
    pub login: bool,
    /// Operation code 02 (Logout) (`logout`, range/enum: `bool`).
    pub logout: bool,
    /// Operation code 03 (Submit Message) (`submitmsg`, range/enum: `bool`).
    pub submitmsg: bool,
    /// Operation code 20 (Deliver Message) (`delivermsg`, range/enum: `bool`).
    pub delivermsg: bool,
    /// Operation code 40 (Alive) (`alive`, range/enum: `bool`).
    pub alive: bool,
    /// 2-digit CIMD operation code (`opcode`, range/enum: `1..99`).
    pub opcode: Option<u8>,
    /// 3-digit odd/even packet number (`pktnum`, range/enum: `1..255`).
    pub pktnum: Option<u8>,
    /// Parameter 010 (User Identity) (`user`, range/enum: `ASCII`).
    pub user: Option<&'a str>,
    /// Parameter 011 (Password) (`pass`, range/enum: `ASCII`).
    pub pass: Option<&'a str>,
    /// Parameter 021 (Destination Address) (`destaddr`, range/enum: `digits`).
    pub destaddr: Option<&'a str>,
    /// Parameter 023 (Originating Address) (`origaddr`, range/enum: `ASCII`).
    pub origaddr: Option<&'a str>,
    /// Parameter 033 (User Data text) (`text`, range/enum: `ASCII`).
    pub text: Option<&'a str>,
    /// Omit trailing 2-hex-digit checksum bytes (`omitck`, range/enum: `bool`).
    pub omitck: bool,
}

impl<'a> CimdSpec<'a> {
    /// Applies a single parsed `cimd` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("login", FieldVal::Flag) => self.login = true,
            ("logout", FieldVal::Flag) => self.logout = true,
            ("submitmsg", FieldVal::Flag) => self.submitmsg = true,
            ("delivermsg", FieldVal::Flag) => self.delivermsg = true,
            ("alive", FieldVal::Flag) => self.alive = true,
            ("opcode", FieldVal::U64(v)) => {
                self.opcode = Some(u8::try_from(*v).map_err(|_| "opcode out of range")?)
            }
            ("pktnum", FieldVal::U64(v)) => {
                self.pktnum = Some(u8::try_from(*v).map_err(|_| "pktnum out of range")?)
            }
            ("user", FieldVal::Str(v)) => self.user = Some(*v),
            ("pass", FieldVal::Str(v)) => self.pass = Some(*v),
            ("destaddr", FieldVal::Str(v)) => self.destaddr = Some(*v),
            ("origaddr", FieldVal::Str(v)) => self.origaddr = Some(*v),
            ("text", FieldVal::Str(v)) => self.text = Some(*v),
            ("omitck", FieldVal::Flag) => self.omitck = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
