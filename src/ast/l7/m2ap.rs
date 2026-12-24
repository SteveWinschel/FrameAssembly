//! LTE eMBMS M2 Application Protocol (`m2ap`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 36.443. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// LTE eMBMS M2 Application Protocol (`m2ap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct M2apSpec<'a> {
    /// Encode M2AP PDU choice=0 (initiatingMessage) (`initiating`, range/enum: `bool`).
    pub initiating: bool,
    /// Encode M2AP PDU choice=1 (successfulOutcome) (`success`, range/enum: `bool`).
    pub success: bool,
    /// Encode M2AP PDU choice=2 (unsuccessfulOutcome) (`unsuccess`, range/enum: `bool`).
    pub unsuccess: bool,
    /// ASN.1 elementary procedure code (`proccode`, range/enum: `0..255`).
    pub proccode: Option<u8>,
    /// PDU criticality value (2-bit PER) (`criticality`, range/enum: `reject|ignore|notify`).
    pub criticality: Option<&'a str>,
    /// Shorthand for M2AP Reset procedure (`reset`, range/enum: `bool`).
    pub reset: bool,
    /// Shorthand for M2AP ErrorIndication procedure (`errorind`, range/enum: `bool`).
    pub errorind: bool,
    /// Shorthand for M2AP Setup/Register initiatingMessage (`setup`, range/enum: `bool`).
    pub setup: bool,
    /// Shorthand for M2AP Setup/Register successfulOutcome (`setupresp`, range/enum: `bool`).
    pub setupresp: bool,
    /// Optional APER-encoded ProtocolIE-Container payload (`iebytes`, range/enum: `hex bytes`).
    pub iebytes: Option<Vec<u8>>,
    /// Shorthand for Session Start (code 0) (`sessionstart`, range/enum: `bool`).
    pub sessionstart: bool,
    /// Shorthand for Session Stop (code 1) (`sessionstop`, range/enum: `bool`).
    pub sessionstop: bool,
    /// Shorthand for MbmsSchedulingInformation (code 2) (`schedinfo`, range/enum: `bool`).
    pub schedinfo: bool,
    /// Shorthand for M2Setup (code 7) (`m2setup`, range/enum: `bool`).
    pub m2setup: bool,
    /// Shorthand for ENBConfigurationUpdate (code 8) (`enbupd`, range/enum: `bool`).
    pub enbupd: bool,
    /// Shorthand for MCEConfigurationUpdate (code 9) (`mceupd`, range/enum: `bool`).
    pub mceupd: bool,
}

impl<'a> M2apSpec<'a> {
    /// Applies a single parsed `m2ap` modifier onto this specification.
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
            ("sessionstart", FieldVal::Flag) => self.sessionstart = true,
            ("sessionstop", FieldVal::Flag) => self.sessionstop = true,
            ("schedinfo", FieldVal::Flag) => self.schedinfo = true,
            ("m2setup", FieldVal::Flag) => self.m2setup = true,
            ("enbupd", FieldVal::Flag) => self.enbupd = true,
            ("mceupd", FieldVal::Flag) => self.mceupd = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
