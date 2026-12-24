//! AllJoyn Name Service Protocol (`ajns`) Abstract Syntax Tree definitions.
//!
//! Standard: AllJoyn Name Service v0/v1 (UDP/TCP 9956). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// AllJoyn Name Service Protocol (`ajns`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AjnsSpec<'a> {
    /// Sender version nibble (`sendver`, range/enum: `0..15`).
    pub sendver: Option<u8>,
    /// Message version nibble (`msgver`, range/enum: `0..15`).
    pub msgver: Option<u8>,
    /// Who-Has question count (`questions`, range/enum: `0..255`).
    pub questions: Option<u8>,
    /// Is-At answer count (`answers`, range/enum: `0..255`).
    pub answers: Option<u8>,
    /// Announcement lifetime timer (s) (`timer`, range/enum: `0..65535`).
    pub timer: Option<u16>,
    /// Advertised AllJoyn well-known bus name (`busname`, range/enum: `0..255B`).
    pub busname: Option<&'a str>,
    /// Daemon GUID bytes (`guid`, range/enum: `16B`).
    pub guid: Option<Vec<u8>>,
    /// Advertised AllJoyn bus port (`nsport`, range/enum: `1..65535`).
    pub nsport: Option<u16>,
}

impl<'a> AjnsSpec<'a> {
    /// Applies a single parsed `ajns` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sendver", FieldVal::U64(v)) => {
                self.sendver = Some(u8::try_from(*v).map_err(|_| "sendver out of range")?);
            }
            ("msgver", FieldVal::U64(v)) => {
                self.msgver = Some(u8::try_from(*v).map_err(|_| "msgver out of range")?);
            }
            ("questions", FieldVal::U64(v)) => {
                self.questions = Some(u8::try_from(*v).map_err(|_| "questions out of range")?);
            }
            ("answers", FieldVal::U64(v)) => {
                self.answers = Some(u8::try_from(*v).map_err(|_| "answers out of range")?);
            }
            ("timer", FieldVal::U64(v)) => {
                self.timer = Some(u16::try_from(*v).map_err(|_| "timer out of range")?);
            }
            ("busname", FieldVal::Str(v)) => self.busname = Some(*v),
            ("guid", FieldVal::Bytes(v)) => self.guid = Some(v.clone()),
            ("nsport", FieldVal::U64(v)) => {
                self.nsport = Some(u16::try_from(*v).map_err(|_| "nsport out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
