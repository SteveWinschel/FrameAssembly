//! RELOAD Framing Protocol (RFC 6940) (`reloadframing`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6940 Section 5.6 (RELOAD Framing, IANA TCP/UDP 6084). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// RELOAD Framing Protocol (RFC 6940) (`reloadframing`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReloadframingSpec {
    /// Framing type (128=DATA, 129=ACK) (`frametype`, range/enum: `128..=129`).
    pub frametype: Option<u8>,
    /// 32-bit framing sequence number (`frameseq`, range/enum: `0..=4294967295`).
    pub frameseq: Option<u32>,
    /// 32-bit received bitmask (ACK frames) (`received`, range/enum: `0..=4294967295`).
    pub received: Option<u32>,
    /// 24-bit DATA length (auto-computed if omitted) (`datalen`, range/enum: `0..=16777215`).
    pub datalen: Option<u32>,
    /// RELOAD ForwardingHeader relo_token (0xD2454C4F) (`token`, range/enum: `0..=4294967295`).
    pub token: Option<u32>,
    /// Overlay hash (ForwardingHeader) (`overlay`, range/enum: `0..=4294967295`).
    pub overlay: Option<u32>,
    /// Configuration sequence (`configseq`, range/enum: `0..=65535`).
    pub configseq: Option<u16>,
    /// Overlay TTL (`hopttl`, range/enum: `0..=255`).
    pub hopttl: Option<u8>,
    /// Fragmentation offset/flags word (`fragflags`, range/enum: `0..=4294967295`).
    pub fragflags: Option<u32>,
    /// Optional inner RELOAD message bytes (for DATA=128) (`bodyhex`, range/enum: `0..1200 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> ReloadframingSpec {
    /// Applies a single parsed `reloadframing` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("frametype", FieldVal::U64(v)) => {
                self.frametype = Some(u8::try_from(*v).map_err(|_| "frametype out of range")?)
            }
            ("frameseq", FieldVal::U64(v)) => {
                self.frameseq = Some(u32::try_from(*v).map_err(|_| "frameseq out of range")?)
            }
            ("received", FieldVal::U64(v)) => {
                self.received = Some(u32::try_from(*v).map_err(|_| "received out of range")?)
            }
            ("datalen", FieldVal::U64(v)) => {
                self.datalen = Some(u32::try_from(*v).map_err(|_| "datalen out of range")?)
            }
            ("token", FieldVal::U64(v)) => {
                self.token = Some(u32::try_from(*v).map_err(|_| "token out of range")?)
            }
            ("overlay", FieldVal::U64(v)) => {
                self.overlay = Some(u32::try_from(*v).map_err(|_| "overlay out of range")?)
            }
            ("configseq", FieldVal::U64(v)) => {
                self.configseq = Some(u16::try_from(*v).map_err(|_| "configseq out of range")?)
            }
            ("hopttl", FieldVal::U64(v)) => {
                self.hopttl = Some(u8::try_from(*v).map_err(|_| "hopttl out of range")?)
            }
            ("fragflags", FieldVal::U64(v)) => {
                self.fragflags = Some(u32::try_from(*v).map_err(|_| "fragflags out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
