//! SPDY Framing Protocol (v3) (`spdy`) Abstract Syntax Tree definitions.
//!
//! Standard: Chromium SPDY Protocol Draft 3 (IANA TCP 6121). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// SPDY Framing Protocol (v3) (`spdy`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SpdySpec {
    /// Control bit (true=control frame, false=data frame) (`control`, range/enum: `true|false`).
    pub control: Option<bool>,
    /// SPDY version (2 or 3) (`spdyver`, range/enum: `2..=3`).
    pub spdyver: Option<u16>,
    /// Control frame type (1=SYN_STREAM, 2=SYN_REPLY, 3=RST_STREAM, 4=SETTINGS, 6=PING, 7=GOAWAY, 8=HEADERS, 9=WINDOW_UPDATE) (`frametype`, range/enum: `1..=9`).
    pub frametype: Option<u16>,
    /// 8-bit frame flags (1=FIN, 2=UNIDIRECTIONAL) (`flags`, range/enum: `0..=255`).
    pub flags: Option<u8>,
    /// PING unique ID / GOAWAY last-good-stream-id (`pingid`, range/enum: `0..=4294967295`).
    pub pingid: Option<u32>,
    /// 31-bit stream ID (data / WINDOW_UPDATE / RST_STREAM) (`streamid`, range/enum: `0..=2147483647`).
    pub streamid: Option<u32>,
    /// RST_STREAM / GOAWAY status code (`statuscode`, range/enum: `0..=11`).
    pub statuscode: Option<u32>,
    /// WINDOW_UPDATE delta window size (`delta`, range/enum: `0..=2147483647`).
    pub delta: Option<u32>,
    /// SYN_STREAM associated-to-stream-id (`associd`, range/enum: `0..=2147483647`).
    pub associd: Option<u32>,
    /// SYN_STREAM priority bits (`priority`, range/enum: `0..=7`).
    pub priority: Option<u8>,
    /// Optional raw frame payload override (`bodyhex`, range/enum: `0..1200 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> SpdySpec {
    /// Applies a single parsed `spdy` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("control", FieldVal::Bool(v)) => self.control = Some(*v),
            ("control", FieldVal::Flag) => self.control = Some(true),
            ("spdyver", FieldVal::U64(v)) => {
                self.spdyver = Some(u16::try_from(*v).map_err(|_| "spdyver out of range")?)
            }
            ("frametype", FieldVal::U64(v)) => {
                self.frametype = Some(u16::try_from(*v).map_err(|_| "frametype out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("pingid", FieldVal::U64(v)) => {
                self.pingid = Some(u32::try_from(*v).map_err(|_| "pingid out of range")?)
            }
            ("streamid", FieldVal::U64(v)) => {
                self.streamid = Some(u32::try_from(*v).map_err(|_| "streamid out of range")?)
            }
            ("statuscode", FieldVal::U64(v)) => {
                self.statuscode = Some(u32::try_from(*v).map_err(|_| "statuscode out of range")?)
            }
            ("delta", FieldVal::U64(v)) => {
                self.delta = Some(u32::try_from(*v).map_err(|_| "delta out of range")?)
            }
            ("associd", FieldVal::U64(v)) => {
                self.associd = Some(u32::try_from(*v).map_err(|_| "associd out of range")?)
            }
            ("priority", FieldVal::U64(v)) => {
                self.priority = Some(u8::try_from(*v).map_err(|_| "priority out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
