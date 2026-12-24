//! BSD Remote Who Protocol (rwho) (`who`) Abstract Syntax Tree definitions.
//!
//! Standard: BSD 4.2 rwhod Protocol (IANA UDP 513). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// BSD Remote Who Protocol (rwho) (`who`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WhoSpec<'a> {
    /// rwho protocol version (1) (`whover`, range/enum: `1..1`).
    pub whover: Option<u8>,
    /// rwho message type (1=STATUS) (`whotype`, range/enum: `1..1`).
    pub whotype: Option<u8>,
    /// Sender Unix timestamp (`sendtime`, range/enum: `0..4294967295`).
    pub sendtime: Option<u32>,
    /// Receiver Unix timestamp (`recvtime`, range/enum: `0..4294967295`).
    pub recvtime: Option<u32>,
    /// Originating 32-byte hostname (`hostname`, range/enum: `max 32 bytes`).
    pub hostname: Option<&'a str>,
    /// 1-minute load average * 100 (`load1`, range/enum: `0..4294967295`).
    pub load1: Option<u32>,
    /// 5-minute load average * 100 (`load5`, range/enum: `0..4294967295`).
    pub load5: Option<u32>,
    /// 15-minute load average * 100 (`load15`, range/enum: `0..4294967295`).
    pub load15: Option<u32>,
    /// System boot Unix timestamp (`boottime`, range/enum: `0..4294967295`).
    pub boottime: Option<u32>,
    /// Optional whoent tty line (adds 24-byte entry) (`ttyline`, range/enum: `max 8 bytes`).
    pub ttyline: Option<&'a str>,
    /// Optional whoent username (`username`, range/enum: `max 8 bytes`).
    pub username: Option<&'a str>,
    /// Optional whoent idle seconds (`idle`, range/enum: `0..4294967295`).
    pub idle: Option<u32>,
}

impl<'a> WhoSpec<'a> {
    /// Applies a single parsed `who` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("whover", FieldVal::U64(v)) => {
                self.whover = Some(u8::try_from(*v).map_err(|_| "whover out of range")?)
            }
            ("whotype", FieldVal::U64(v)) => {
                self.whotype = Some(u8::try_from(*v).map_err(|_| "whotype out of range")?)
            }
            ("sendtime", FieldVal::U64(v)) => {
                self.sendtime = Some(u32::try_from(*v).map_err(|_| "sendtime out of range")?)
            }
            ("recvtime", FieldVal::U64(v)) => {
                self.recvtime = Some(u32::try_from(*v).map_err(|_| "recvtime out of range")?)
            }
            ("hostname", FieldVal::Str(v)) => self.hostname = Some(*v),
            ("load1", FieldVal::U64(v)) => {
                self.load1 = Some(u32::try_from(*v).map_err(|_| "load1 out of range")?)
            }
            ("load5", FieldVal::U64(v)) => {
                self.load5 = Some(u32::try_from(*v).map_err(|_| "load5 out of range")?)
            }
            ("load15", FieldVal::U64(v)) => {
                self.load15 = Some(u32::try_from(*v).map_err(|_| "load15 out of range")?)
            }
            ("boottime", FieldVal::U64(v)) => {
                self.boottime = Some(u32::try_from(*v).map_err(|_| "boottime out of range")?)
            }
            ("ttyline", FieldVal::Str(v)) => self.ttyline = Some(*v),
            ("username", FieldVal::Str(v)) => self.username = Some(*v),
            ("idle", FieldVal::U64(v)) => {
                self.idle = Some(u32::try_from(*v).map_err(|_| "idle out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
