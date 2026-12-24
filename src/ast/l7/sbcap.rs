//! SBc Application Part (`sbcap`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 29.168. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// SBc Application Part (`sbcap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SbcapSpec<'a> {
    /// Encode SBcAP PDU choice=0 (initiatingMessage) (`initiating`, range/enum: `bool`).
    pub initiating: bool,
    /// Encode SBcAP PDU choice=1 (successfulOutcome) (`success`, range/enum: `bool`).
    pub success: bool,
    /// Encode SBcAP PDU choice=2 (unsuccessfulOutcome) (`unsuccess`, range/enum: `bool`).
    pub unsuccess: bool,
    /// ASN.1 elementary procedure code (`proccode`, range/enum: `0..255`).
    pub proccode: Option<u8>,
    /// PDU criticality value (2-bit PER) (`criticality`, range/enum: `reject|ignore|notify`).
    pub criticality: Option<&'a str>,
    /// Shorthand for SBcAP Reset procedure (`reset`, range/enum: `bool`).
    pub reset: bool,
    /// Shorthand for SBcAP ErrorIndication procedure (`errorind`, range/enum: `bool`).
    pub errorind: bool,
    /// Shorthand for SBcAP Setup/Register initiatingMessage (`setup`, range/enum: `bool`).
    pub setup: bool,
    /// Shorthand for SBcAP Setup/Register successfulOutcome (`setupresp`, range/enum: `bool`).
    pub setupresp: bool,
    /// Optional APER-encoded ProtocolIE-Container payload (`iebytes`, range/enum: `hex bytes`).
    pub iebytes: Option<Vec<u8>>,
    /// Shorthand for Write-Replace Warning (code 0) (`writereplace`, range/enum: `bool`).
    pub writereplace: bool,
    /// Shorthand for Stop Warning (code 1) (`stopwarning`, range/enum: `bool`).
    pub stopwarning: bool,
    /// Shorthand for PWS-Failure-Indication (code 3) (`pwscancel`, range/enum: `bool`).
    pub pwscancel: bool,
    /// Shorthand for PWS-Restart-Indication (code 2) (`pwsrestart`, range/enum: `bool`).
    pub pwsrestart: bool,
    /// Message-Identifier IE value (`msgid`, range/enum: `0..65535`).
    pub msgid: Option<u16>,
    /// Serial-Number IE value (`serialnum`, range/enum: `0..65535`).
    pub serialnum: Option<u16>,
}

impl<'a> SbcapSpec<'a> {
    /// Applies a single parsed `sbcap` modifier onto this specification.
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
            ("stopwarning", FieldVal::Flag) => self.stopwarning = true,
            ("pwscancel", FieldVal::Flag) => self.pwscancel = true,
            ("pwsrestart", FieldVal::Flag) => self.pwsrestart = true,
            ("msgid", FieldVal::U64(v)) => {
                self.msgid = Some(u16::try_from(*v).map_err(|_| "msgid out of range")?)
            }
            ("serialnum", FieldVal::U64(v)) => {
                self.serialnum = Some(u16::try_from(*v).map_err(|_| "serialnum out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
