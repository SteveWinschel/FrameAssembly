//! BSD Remote Login Protocol (rlogin) (`rlogin`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1282 (IANA TCP 513). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// BSD Remote Login Protocol (rlogin) (`rlogin`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RloginSpec<'a> {
    /// Client-side username (`clientuser`, range/enum: `utf8`).
    pub clientuser: Option<&'a str>,
    /// Requested server-side username (`serveruser`, range/enum: `utf8`).
    pub serveruser: Option<&'a str>,
    /// Terminal type name (`termtype`, range/enum: `utf8`).
    pub termtype: Option<&'a str>,
    /// Terminal baud speed (`termspeed`, range/enum: `300..115200`).
    pub termspeed: Option<u32>,
    /// Emit 0xff 0xff 's' 's' window-size control message (`controlmsg`, range/enum: `bool`).
    pub controlmsg: bool,
    /// Terminal rows (window size) (`rows`, range/enum: `1..500`).
    pub rows: Option<u16>,
    /// Terminal columns (window size) (`cols`, range/enum: `1..500`).
    pub cols: Option<u16>,
    /// Terminal width in pixels (`xpixel`, range/enum: `0..65535`).
    pub xpixel: Option<u16>,
    /// Terminal height in pixels (`ypixel`, range/enum: `0..65535`).
    pub ypixel: Option<u16>,
    /// Raw terminal stream bytes (non-startup) (`rawdata`, range/enum: `utf8`).
    pub rawdata: Option<&'a str>,
}

impl<'a> RloginSpec<'a> {
    /// Applies a single parsed `rlogin` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("clientuser", FieldVal::Str(v)) => self.clientuser = Some(*v),
            ("serveruser", FieldVal::Str(v)) => self.serveruser = Some(*v),
            ("termtype", FieldVal::Str(v)) => self.termtype = Some(*v),
            ("termspeed", FieldVal::U64(v)) => {
                self.termspeed = Some(u32::try_from(*v).map_err(|_| "termspeed out of range")?)
            }
            ("controlmsg", FieldVal::Flag) => self.controlmsg = true,
            ("rows", FieldVal::U64(v)) => {
                self.rows = Some(u16::try_from(*v).map_err(|_| "rows out of range")?)
            }
            ("cols", FieldVal::U64(v)) => {
                self.cols = Some(u16::try_from(*v).map_err(|_| "cols out of range")?)
            }
            ("xpixel", FieldVal::U64(v)) => {
                self.xpixel = Some(u16::try_from(*v).map_err(|_| "xpixel out of range")?)
            }
            ("ypixel", FieldVal::U64(v)) => {
                self.ypixel = Some(u16::try_from(*v).map_err(|_| "ypixel out of range")?)
            }
            ("rawdata", FieldVal::Str(v)) => self.rawdata = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
