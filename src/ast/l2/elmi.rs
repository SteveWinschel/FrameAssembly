//! MEF 16 Ethernet Local Management Interface (E-LMI) (`elmi`) Abstract Syntax Tree definitions.
//!
//! Standard: MEF 16 Implementation Agreement. Layer: `L2` (`L2MacOnly`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// MEF 16 Ethernet Local Management Interface (E-LMI) (`elmi`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ElmiSpec<'a> {
    /// E-LMI protocol version (1) (`version`, range/enum: `1..255`).
    pub version: Option<u8>,
    /// Message type (0x75=StatusEnquiry, 0x7D=Status) (`msgtype`, range/enum: `0x75..0x7D`).
    pub msgtype: Option<u8>,
    /// Shorthand for Status Enquiry (0x75) (`enquiry`, range/enum: `bool`).
    pub enquiry: Option<bool>,
    /// Shorthand for Status (0x7D) (`status`, range/enum: `bool`).
    pub status: Option<bool>,
    /// Report Type (0=FullStatus, 1=Check, 2=FullStatusCont) (`reporttype`, range/enum: `0..2`).
    pub reporttype: Option<u8>,
    /// Sequence Number IE send seq (`sendseq`, range/enum: `0..255`).
    pub sendseq: Option<u8>,
    /// Sequence Number IE recv seq (`recvseq`, range/enum: `0..255`).
    pub recvseq: Option<u8>,
    /// Data Instance IE (`datainst`, range/enum: `0..4294967295`).
    pub datainst: Option<u32>,
    /// EVC Reference ID (`evcid`, range/enum: `0..65535`).
    pub evcid: Option<u16>,
    /// EVC Status (0=NotActive, 1=NewNotActive, 2=Active) (`evcstatus`, range/enum: `0..2`).
    pub evcstatus: Option<u8>,
    /// UNI Identifier IE string (`uniname`, range/enum: `ASCII`).
    pub uniname: Option<&'a str>,
    /// CE-VLAN ID/EVC map IE bytes (`cevlans`, range/enum: `hex`).
    pub cevlans: Option<Vec<u8>>,
}

impl<'a> ElmiSpec<'a> {
    /// Applies a single parsed `elmi` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?)
            }
            ("msgtype", FieldVal::U64(v)) => {
                self.msgtype = Some(u8::try_from(*v).map_err(|_| "msgtype out of range")?)
            }
            ("enquiry", FieldVal::Bool(v)) => self.enquiry = Some(*v),
            ("enquiry", FieldVal::Flag) => self.enquiry = Some(true),
            ("status", FieldVal::Bool(v)) => self.status = Some(*v),
            ("status", FieldVal::Flag) => self.status = Some(true),
            ("reporttype", FieldVal::U64(v)) => {
                self.reporttype = Some(u8::try_from(*v).map_err(|_| "reporttype out of range")?)
            }
            ("sendseq", FieldVal::U64(v)) => {
                self.sendseq = Some(u8::try_from(*v).map_err(|_| "sendseq out of range")?)
            }
            ("recvseq", FieldVal::U64(v)) => {
                self.recvseq = Some(u8::try_from(*v).map_err(|_| "recvseq out of range")?)
            }
            ("datainst", FieldVal::U64(v)) => {
                self.datainst = Some(u32::try_from(*v).map_err(|_| "datainst out of range")?)
            }
            ("evcid", FieldVal::U64(v)) => {
                self.evcid = Some(u16::try_from(*v).map_err(|_| "evcid out of range")?)
            }
            ("evcstatus", FieldVal::U64(v)) => {
                self.evcstatus = Some(u8::try_from(*v).map_err(|_| "evcstatus out of range")?)
            }
            ("uniname", FieldVal::Str(v)) => self.uniname = Some(*v),
            ("cevlans", FieldVal::Bytes(v)) => self.cevlans = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
