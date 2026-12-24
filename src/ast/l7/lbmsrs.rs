//! 29West LBM Stateful Resolution Service (`lbmsrs`) Abstract Syntax Tree definitions.
//!
//! Standard: Informatica Ultra Messaging SRS (RSocket framing over TCP). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// 29West LBM Stateful Resolution Service (`lbmsrs`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LbmsrsSpec<'a> {
    /// RSocket stream ID (`streamid`, range/enum: `0..2147483647`).
    pub streamid: Option<u32>,
    /// RSocket frame type (3=KEEPALIVE, 1=SETUP, 4=REQUEST_RESPONSE) (`frametype`, range/enum: `0..63`).
    pub frametype: Option<u8>,
    /// RSocket frame flags (`flags`, range/enum: `0..1023`).
    pub flags: Option<u16>,
    /// SRS message ID (`msgid`, range/enum: `0..65535`).
    pub msgid: Option<u16>,
    /// SRS client identifier (`clientid`, range/enum: `0..18446744073709551615`).
    pub clientid: Option<u64>,
    /// Local domain ID (`domainid`, range/enum: `0..4294967295`).
    pub domainid: Option<u32>,
    /// Keepalive last received position (`lastpos`, range/enum: `0..18446744073709551615`).
    pub lastpos: Option<u64>,
    /// Optional RSocket metadata string (`metadata`, range/enum: `0..128 bytes`).
    pub metadata: Option<&'a str>,
}

impl<'a> LbmsrsSpec<'a> {
    /// Applies a single parsed `lbmsrs` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("streamid", FieldVal::U64(v)) => {
                self.streamid = Some(u32::try_from(*v).map_err(|_| "streamid out of range")?);
            }
            ("frametype", FieldVal::U64(v)) => {
                self.frametype = Some(u8::try_from(*v).map_err(|_| "frametype out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u16::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?);
            }
            ("clientid", FieldVal::U64(v)) => self.clientid = Some(*v),
            ("domainid", FieldVal::U64(v)) => {
                self.domainid = Some(u32::try_from(*v).map_err(|_| "domainid out of range")?);
            }
            ("lastpos", FieldVal::U64(v)) => self.lastpos = Some(*v),
            ("metadata", FieldVal::Str(v)) => self.metadata = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
