//! Health Level Seven v2.x (HL7 over MLLP) (`hl7`) Abstract Syntax Tree definitions.
//!
//! Standard: HL7 v2.x over MLLP (IANA TCP 2575). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// Health Level Seven v2.x (HL7 over MLLP) (`hl7`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hl7Spec<'a> {
    /// MSH-3 sending application (`sendingapp`, range/enum: `1..64 ASCII chars`).
    pub sendingapp: Option<&'a str>,
    /// MSH-4 sending facility (`sendingfac`, range/enum: `1..64 ASCII chars`).
    pub sendingfac: Option<&'a str>,
    /// MSH-5 receiving application (`recvapp`, range/enum: `1..64 ASCII chars`).
    pub recvapp: Option<&'a str>,
    /// MSH-6 receiving facility (`recvfac`, range/enum: `1..64 ASCII chars`).
    pub recvfac: Option<&'a str>,
    /// MSH-7 message date/time (`msgtime`, range/enum: `YYYYMMDDHHMMSS`).
    pub msgtime: Option<&'a str>,
    /// MSH-9 message type^trigger event (`msgtype`, range/enum: `ADT^A01|ORU^R01|ORM^O01|ACK|SIU^S12|MDM^T02`).
    pub msgtype: Option<&'a str>,
    /// MSH-10 message control ID (`controlid`, range/enum: `1..20 ASCII chars`).
    pub controlid: Option<&'a str>,
    /// MSH-11 processing ID (P=Production, T=Training, D=Debugging) (`procid`, range/enum: `P|T|D`).
    pub procid: Option<&'a str>,
    /// MSH-12 HL7 version ID (`hl7ver`, range/enum: `2.1|2.2|2.3|2.3.1|2.4|2.5|2.5.1|2.6|2.7|2.8`).
    pub hl7ver: Option<&'a str>,
    /// Wrap message in MLLP 0x0B ... 0x1C 0x0D framing (`mllp`, range/enum: `true|false`).
    pub mllp: Option<bool>,
    /// Optional MSA segment acknowledgement code (`ackcode`, range/enum: `AA|AE|AR|CA|CE|CR`).
    pub ackcode: Option<&'a str>,
    /// Optional additional CR-separated segments (e.g., EVN/PID/OBX) (`segments`, range/enum: `0..2048 ASCII chars`).
    pub segments: Option<&'a str>,
}

impl<'a> Hl7Spec<'a> {
    /// Applies a single parsed `hl7` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("sendingapp", FieldVal::Str(v)) => self.sendingapp = Some(*v),
            ("sendingfac", FieldVal::Str(v)) => self.sendingfac = Some(*v),
            ("recvapp", FieldVal::Str(v)) => self.recvapp = Some(*v),
            ("recvfac", FieldVal::Str(v)) => self.recvfac = Some(*v),
            ("msgtime", FieldVal::Str(v)) => self.msgtime = Some(*v),
            ("msgtype", FieldVal::Str(v)) => self.msgtype = Some(*v),
            ("controlid", FieldVal::Str(v)) => self.controlid = Some(*v),
            ("procid", FieldVal::Str(v)) => self.procid = Some(*v),
            ("hl7ver", FieldVal::Str(v)) => self.hl7ver = Some(*v),
            ("mllp", FieldVal::Bool(v)) => self.mllp = Some(*v),
            ("mllp", FieldVal::Flag) => self.mllp = Some(true),
            ("ackcode", FieldVal::Str(v)) => self.ackcode = Some(*v),
            ("segments", FieldVal::Str(v)) => self.segments = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
