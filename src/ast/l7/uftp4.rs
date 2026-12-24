//! UFTP v4 Multicast File Transfer (`uftp4`) Abstract Syntax Tree definitions.
//!
//! Standard: UFTP v4 Protocol Specification (IANA UDP 1044). Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// UFTP v4 Multicast File Transfer (`uftp4`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Uftp4Spec {
    /// UFTP v4 function code (1=ANNOUNCE, 2=REGISTER, 4=FILEINFO, 7=FILESEG, 9=DONE, 10=STATUS, 11=COMPLETE) (`func`, range/enum: `1..=16`).
    pub func: Option<u8>,
    /// UFTP sequence number (`uftpseq`, range/enum: `0..=65535`).
    pub uftpseq: Option<u16>,
    /// 32-bit sender host ID (often IPv4) (`srcid`, range/enum: `0..=4294967295`).
    pub srcid: Option<u32>,
    /// Multicast transfer group ID (`groupid`, range/enum: `0..=4294967295`).
    pub groupid: Option<u32>,
    /// Group instance ID (`groupinst`, range/enum: `0..=255`).
    pub groupinst: Option<u8>,
    /// Encoded group round-trip time (`grtt`, range/enum: `0..=255`).
    pub grtt: Option<u8>,
    /// Estimated receiver group size (`groupsize`, range/enum: `0..=65535`).
    pub groupsize: Option<u16>,
    /// Sub-header length in 32-bit words (`hlen`, range/enum: `1..=255`).
    pub hlen: Option<u8>,
    /// Message-specific flags byte (`flags`, range/enum: `0..=255`).
    pub flags: Option<u8>,
    /// Robustness factor (announce) (`robust`, range/enum: `1..=50`).
    pub robust: Option<u8>,
    /// Congestion control type (0=NONE, 1=UFTP3, 2=TFMCC) (`cctype`, range/enum: `0..=2`).
    pub cctype: Option<u8>,
    /// Optional sub-header/data payload (`bodyhex`, range/enum: `0..1024 bytes hex`).
    pub bodyhex: Option<Vec<u8>>,
}

impl<'a> Uftp4Spec {
    /// Applies a single parsed `uftp4` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("func", FieldVal::U64(v)) => {
                self.func = Some(u8::try_from(*v).map_err(|_| "func out of range")?)
            }
            ("uftpseq", FieldVal::U64(v)) => {
                self.uftpseq = Some(u16::try_from(*v).map_err(|_| "uftpseq out of range")?)
            }
            ("srcid", FieldVal::U64(v)) => {
                self.srcid = Some(u32::try_from(*v).map_err(|_| "srcid out of range")?)
            }
            ("groupid", FieldVal::U64(v)) => {
                self.groupid = Some(u32::try_from(*v).map_err(|_| "groupid out of range")?)
            }
            ("groupinst", FieldVal::U64(v)) => {
                self.groupinst = Some(u8::try_from(*v).map_err(|_| "groupinst out of range")?)
            }
            ("grtt", FieldVal::U64(v)) => {
                self.grtt = Some(u8::try_from(*v).map_err(|_| "grtt out of range")?)
            }
            ("groupsize", FieldVal::U64(v)) => {
                self.groupsize = Some(u16::try_from(*v).map_err(|_| "groupsize out of range")?)
            }
            ("hlen", FieldVal::U64(v)) => {
                self.hlen = Some(u8::try_from(*v).map_err(|_| "hlen out of range")?)
            }
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?)
            }
            ("robust", FieldVal::U64(v)) => {
                self.robust = Some(u8::try_from(*v).map_err(|_| "robust out of range")?)
            }
            ("cctype", FieldVal::U64(v)) => {
                self.cctype = Some(u8::try_from(*v).map_err(|_| "cctype out of range")?)
            }
            ("bodyhex", FieldVal::Bytes(v)) => self.bodyhex = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
