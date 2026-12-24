//! Message Send Protocol 2 (MSP) (`msp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1312 (<https://datatracker.ietf.org/doc/html/rfc1312>). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// Message Send Protocol 2 (MSP) (`msp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MspSpec<'a> {
    /// RFC 1312 revision byte ('B' = 0x42) (`rev`, range/enum: `B`).
    pub rev: Option<&'a str>,
    /// Target username (null-terminated ISO-8859-1) (`recipient`, range/enum: `0..128 bytes`).
    pub recipient: Option<&'a str>,
    /// Target terminal name (`reciptty`, range/enum: `0..64 bytes`).
    pub reciptty: Option<&'a str>,
    /// Sender username (`sender`, range/enum: `0..128 bytes`).
    pub sender: Option<&'a str>,
    /// Sender terminal name (`sendtty`, range/enum: `0..64 bytes`).
    pub sendtty: Option<&'a str>,
    /// Optional authorization/dedup cookie (`cookie`, range/enum: `0..64 bytes`).
    pub cookie: Option<&'a str>,
    /// Message body (`message`, range/enum: `0..1024 bytes`).
    pub message: Option<&'a str>,
}

impl<'a> MspSpec<'a> {
    /// Applies a single parsed `msp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("rev", FieldVal::Str(v)) => self.rev = Some(*v),
            ("recipient", FieldVal::Str(v)) => self.recipient = Some(*v),
            ("reciptty", FieldVal::Str(v)) => self.reciptty = Some(*v),
            ("sender", FieldVal::Str(v)) => self.sender = Some(*v),
            ("sendtty", FieldVal::Str(v)) => self.sendtty = Some(*v),
            ("cookie", FieldVal::Str(v)) => self.cookie = Some(*v),
            ("message", FieldVal::Str(v)) => self.message = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
