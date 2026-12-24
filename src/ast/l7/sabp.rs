//! Service Area Broadcast Protocol (`sabp`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 25.419. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Service Area Broadcast Protocol (`sabp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SabpSpec<'a> {
    /// Encode SABP PDU choice=0 (initiatingMessage) (`initiating`, range/enum: `bool`).
    pub initiating: bool,
    /// Encode SABP PDU choice=1 (successfulOutcome) (`success`, range/enum: `bool`).
    pub success: bool,
    /// Encode SABP PDU choice=2 (unsuccessfulOutcome) (`unsuccess`, range/enum: `bool`).
    pub unsuccess: bool,
    /// ASN.1 elementary procedure code (`proccode`, range/enum: `0..255`).
    pub proccode: Option<u8>,
    /// PDU criticality value (2-bit PER) (`criticality`, range/enum: `reject|ignore|notify`).
    pub criticality: Option<&'a str>,
    /// Shorthand for SABP Reset procedure (`reset`, range/enum: `bool`).
    pub reset: bool,
    /// Shorthand for SABP ErrorIndication procedure (`errorind`, range/enum: `bool`).
    pub errorind: bool,
    /// Shorthand for SABP Setup/Register initiatingMessage (`setup`, range/enum: `bool`).
    pub setup: bool,
    /// Shorthand for SABP Setup/Register successfulOutcome (`setupresp`, range/enum: `bool`).
    pub setupresp: bool,
    /// Optional APER-encoded ProtocolIE-Container payload (`iebytes`, range/enum: `hex bytes`).
    pub iebytes: Option<Vec<u8>>,
    /// Shorthand for Write-Replace (code 0) (`writereplace`, range/enum: `bool`).
    pub writereplace: bool,
    /// Shorthand for Kill (code 1) (`kill`, range/enum: `bool`).
    pub kill: bool,
    /// Shorthand for Load-Status-Enquiry (code 2) (`loadstatus`, range/enum: `bool`).
    pub loadstatus: bool,
    /// Shorthand for Message-Status-Query (code 3) (`msgstatus`, range/enum: `bool`).
    pub msgstatus: bool,
    /// Shorthand for Restart-Indication (code 5) (`restart`, range/enum: `bool`).
    pub restart: bool,
    /// Shorthand for Failure-Indication (code 6) (`failure`, range/enum: `bool`).
    pub failure: bool,
}

impl<'a> SabpSpec<'a> {
    /// Applies a single parsed `sabp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("initiating", FieldVal::Flag) => self.initiating = true,
            ("success", FieldVal::Flag) => self.success = true,
            ("unsuccess", FieldVal::Flag) => self.unsuccess = true,
            ("proccode", FieldVal::U64(v)) => {
                self.proccode = Some(u8::try_from(*v).map_err(|_| "proccode out of range")?)
            }
            ("criticality", FieldVal::Str(v)) => self.criticality = Some(*v),
            ("reset", FieldVal::Flag) => self.reset = true,
            ("errorind", FieldVal::Flag) => self.errorind = true,
            ("setup", FieldVal::Flag) => self.setup = true,
            ("setupresp", FieldVal::Flag) => self.setupresp = true,
            ("iebytes", FieldVal::Bytes(v)) => self.iebytes = Some(v.clone()),
            ("writereplace", FieldVal::Flag) => self.writereplace = true,
            ("kill", FieldVal::Flag) => self.kill = true,
            ("loadstatus", FieldVal::Flag) => self.loadstatus = true,
            ("msgstatus", FieldVal::Flag) => self.msgstatus = true,
            ("restart", FieldVal::Flag) => self.restart = true,
            ("failure", FieldVal::Flag) => self.failure = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
