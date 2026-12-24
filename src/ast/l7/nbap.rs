//! UMTS Node B Application Part (`nbap`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 25.433. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// UMTS Node B Application Part (`nbap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NbapSpec<'a> {
    /// Encode NBAP PDU choice=0 (initiatingMessage) (`initiating`, range/enum: `bool`).
    pub initiating: bool,
    /// Encode NBAP PDU choice=1 (successfulOutcome) (`success`, range/enum: `bool`).
    pub success: bool,
    /// Encode NBAP PDU choice=2 (unsuccessfulOutcome) (`unsuccess`, range/enum: `bool`).
    pub unsuccess: bool,
    /// ASN.1 elementary procedure code (`proccode`, range/enum: `0..255`).
    pub proccode: Option<u8>,
    /// PDU criticality value (2-bit PER) (`criticality`, range/enum: `reject|ignore|notify`).
    pub criticality: Option<&'a str>,
    /// Shorthand for NBAP Reset procedure (`reset`, range/enum: `bool`).
    pub reset: bool,
    /// Shorthand for NBAP ErrorIndication procedure (`errorind`, range/enum: `bool`).
    pub errorind: bool,
    /// Shorthand for NBAP Setup/Register initiatingMessage (`setup`, range/enum: `bool`).
    pub setup: bool,
    /// Shorthand for NBAP Setup/Register successfulOutcome (`setupresp`, range/enum: `bool`).
    pub setupresp: bool,
    /// Optional APER-encoded ProtocolIE-Container payload (`iebytes`, range/enum: `hex bytes`).
    pub iebytes: Option<Vec<u8>>,
    /// Shorthand for Cell Setup (code 4) (`cellsetup`, range/enum: `bool`).
    pub cellsetup: bool,
    /// Shorthand for Audit (code 2) (`audit`, range/enum: `bool`).
    pub audit: bool,
    /// Shorthand for Radio Link Setup (code 21) (`rlsetup`, range/enum: `bool`).
    pub rlsetup: bool,
    /// Shorthand for Radio Link Reconfiguration (code 22) (`rlreconf`, range/enum: `bool`).
    pub rlreconf: bool,
    /// Shorthand for Radio Link Deletion (code 24) (`rldelete`, range/enum: `bool`).
    pub rldelete: bool,
    /// Shorthand for Resource Status Indication (code 29) (`resstatus`, range/enum: `bool`).
    pub resstatus: bool,
}

impl<'a> NbapSpec<'a> {
    /// Applies a single parsed `nbap` modifier onto this specification.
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
            ("cellsetup", FieldVal::Flag) => self.cellsetup = true,
            ("audit", FieldVal::Flag) => self.audit = true,
            ("rlsetup", FieldVal::Flag) => self.rlsetup = true,
            ("rlreconf", FieldVal::Flag) => self.rlreconf = true,
            ("rldelete", FieldVal::Flag) => self.rldelete = true,
            ("resstatus", FieldVal::Flag) => self.resstatus = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
