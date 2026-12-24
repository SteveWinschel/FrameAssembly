//! AFS/Rx RPC Protocol (`rx`) Abstract Syntax Tree definitions.
//!
//! Standard: Transarc/OpenAFS Rx RPC Specification (IANA UDP 7000-7009, 7021). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;

/// AFS/Rx RPC Protocol (`rx`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RxSpec {
    /// Sender epoch timestamp/ID (`epoch`, range/enum: `0..=4294967295`).
    pub epoch: Option<u32>,
    /// Rx connection ID (`cid`, range/enum: `0..=4294967295`).
    pub cid: Option<u32>,
    /// RPC call number within connection (`callnum`, range/enum: `0..=4294967295`).
    pub callnum: Option<u32>,
    /// Packet sequence number (0 for control packets) (`rxseq`, range/enum: `0..=4294967295`).
    pub rxseq: Option<u32>,
    /// Per-packet monotonic serial number (`serial`, range/enum: `0..=4294967295`).
    pub serial: Option<u32>,
    /// Rx packet type (1=DATA, 4=ACK, 5=BUSY, 6=ABORT, 7=ACKALL, 8=CHALLENGE, 9=RESPONSE, 13=VERSION) (`rxtype`, range/enum: `1..=13`).
    pub rxtype: Option<u8>,
    /// Flags (1=CLIENT_INIT, 2=REQ_ACK, 4=LAST_PKT, 8=MORE_PKTS, 16=FREE_PKT) (`rxflags`, range/enum: `0..=255`).
    pub rxflags: Option<u8>,
    /// Application user status byte (`userstatus`, range/enum: `0..=255`).
    pub userstatus: Option<u8>,
    /// Security index (0=rxnull, 2=rxkad) (`secindex`, range/enum: `0..=3`).
    pub secindex: Option<u8>,
    /// Rx service ID (0=pure Rx) (`serviceid`, range/enum: `0..=65535`).
    pub serviceid: Option<u16>,
    /// ACK packet buffer space (`bufspace`, range/enum: `0..=65535`).
    pub bufspace: Option<u16>,
    /// ACK reason code (1=REQUESTED, 2=DUPLICATE, 4=EXCEEDS_WINDOW) (`reason`, range/enum: `0..=9`).
    pub reason: Option<u8>,
    /// Error code for ABORT packets (`abortcode`, range/enum: `0..=4294967295`).
    pub abortcode: Option<u32>,
}

impl<'a> RxSpec {
    /// Applies a single parsed `rx` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("epoch", FieldVal::U64(v)) => {
                self.epoch = Some(u32::try_from(*v).map_err(|_| "epoch out of range")?)
            }
            ("cid", FieldVal::U64(v)) => {
                self.cid = Some(u32::try_from(*v).map_err(|_| "cid out of range")?)
            }
            ("callnum", FieldVal::U64(v)) => {
                self.callnum = Some(u32::try_from(*v).map_err(|_| "callnum out of range")?)
            }
            ("rxseq", FieldVal::U64(v)) => {
                self.rxseq = Some(u32::try_from(*v).map_err(|_| "rxseq out of range")?)
            }
            ("serial", FieldVal::U64(v)) => {
                self.serial = Some(u32::try_from(*v).map_err(|_| "serial out of range")?)
            }
            ("rxtype", FieldVal::U64(v)) => {
                self.rxtype = Some(u8::try_from(*v).map_err(|_| "rxtype out of range")?)
            }
            ("rxflags", FieldVal::U64(v)) => {
                self.rxflags = Some(u8::try_from(*v).map_err(|_| "rxflags out of range")?)
            }
            ("userstatus", FieldVal::U64(v)) => {
                self.userstatus = Some(u8::try_from(*v).map_err(|_| "userstatus out of range")?)
            }
            ("secindex", FieldVal::U64(v)) => {
                self.secindex = Some(u8::try_from(*v).map_err(|_| "secindex out of range")?)
            }
            ("serviceid", FieldVal::U64(v)) => {
                self.serviceid = Some(u16::try_from(*v).map_err(|_| "serviceid out of range")?)
            }
            ("bufspace", FieldVal::U64(v)) => {
                self.bufspace = Some(u16::try_from(*v).map_err(|_| "bufspace out of range")?)
            }
            ("reason", FieldVal::U64(v)) => {
                self.reason = Some(u8::try_from(*v).map_err(|_| "reason out of range")?)
            }
            ("abortcode", FieldVal::U64(v)) => {
                self.abortcode = Some(u32::try_from(*v).map_err(|_| "abortcode out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
