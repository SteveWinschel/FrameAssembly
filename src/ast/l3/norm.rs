//! NACK-Oriented Reliable Multicast (NORM) (`norm`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 5740 (NACK-Oriented Reliable Multicast Protocol). Layer: `L3` (`L3Udp`).

use crate::ast::field_bag::FieldVal;

/// NACK-Oriented Reliable Multicast (NORM) (`norm`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NormSpec<'a> {
    /// NORM version nibble (1 per RFC 5740) (`version`, range/enum: `1..1`).
    pub version: Option<u8>,
    /// Message type (1=INFO, 2=DATA, 3=CMD, 4=NACK, 5=ACK, 6=REPORT) (`msgtype`, range/enum: `1..6`).
    pub msgtype: Option<u8>,
    /// Header length in 32-bit words (`hlen`, range/enum: `2..255`).
    pub hlen: Option<u8>,
    /// Packet sequence number (`sequence`, range/enum: `0..65535`).
    pub sequence: Option<u16>,
    /// 32-bit NORM Node Source ID (`sourceid`, range/enum: `IPv4/u32`).
    pub sourceid: Option<&'a str>,
    /// Session instance ID (`instanceid`, range/enum: `0..65535`).
    pub instanceid: Option<u16>,
    /// Quantized group RTT (`grtt`, range/enum: `0..255`).
    pub grtt: Option<u8>,
    /// Backoff factor byte (`backoff`, range/enum: `0..255`).
    pub backoff: Option<u8>,
    /// Quantized group size estimate (`gsize`, range/enum: `0..255`).
    pub gsize: Option<u8>,
    /// INFO/DATA flags (repair, explicit, info, unreliable, file, stream, msgstart) (`flags`, range/enum: `0..127`).
    pub flags: Option<u8>,
    /// Object Transport ID (`objtid`, range/enum: `0..65535`).
    pub objtid: Option<u16>,
}

impl<'a> NormSpec<'a> {
    /// Applies a single parsed `norm` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?);
            }
            ("hlen", FieldVal::U64(v)) => {
                self.hlen = Some(u8::try_from(*v).map_err(|_| "hlen out of range")?);
            }
            ("sequence", FieldVal::U64(v)) => {
                self.sequence = Some(u16::try_from(*v).map_err(|_| "sequence out of range")?);
            }
            ("sourceid", FieldVal::Str(v)) => self.sourceid = Some(*v),
            ("instanceid", FieldVal::U64(v)) => {
                self.instanceid = Some(u16::try_from(*v).map_err(|_| "instanceid out of range")?);
            }
            ("grtt", FieldVal::U64(v)) => {
                self.grtt = Some(u8::try_from(*v).map_err(|_| "grtt out of range")?);
            }
            ("backoff", FieldVal::U64(v)) => {
                self.backoff = Some(u8::try_from(*v).map_err(|_| "backoff out of range")?);
            }
            ("gsize", FieldVal::U64(v)) => {
                self.gsize = Some(u8::try_from(*v).map_err(|_| "gsize out of range")?);
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("objtid", FieldVal::U64(v)) => {
                self.objtid = Some(u16::try_from(*v).map_err(|_| "objtid out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
