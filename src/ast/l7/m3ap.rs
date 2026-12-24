//! LTE eMBMS M3 Application Protocol (`m3ap`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 36.444. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// LTE eMBMS M3 Application Protocol (`m3ap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct M3apSpec<'a> {
    /// Encode M3AP PDU choice=0 (initiatingMessage) (`initiating`, range/enum: `bool`).
    pub initiating: bool,
    /// Encode M3AP PDU choice=1 (successfulOutcome) (`success`, range/enum: `bool`).
    pub success: bool,
    /// Encode M3AP PDU choice=2 (unsuccessfulOutcome) (`unsuccess`, range/enum: `bool`).
    pub unsuccess: bool,
    /// ASN.1 elementary procedure code (`proccode`, range/enum: `0..255`).
    pub proccode: Option<u8>,
    /// PDU criticality value (2-bit PER) (`criticality`, range/enum: `reject|ignore|notify`).
    pub criticality: Option<&'a str>,
    /// Shorthand for M3AP Reset procedure (`reset`, range/enum: `bool`).
    pub reset: bool,
    /// Shorthand for M3AP ErrorIndication procedure (`errorind`, range/enum: `bool`).
    pub errorind: bool,
    /// Shorthand for M3AP Setup/Register initiatingMessage (`setup`, range/enum: `bool`).
    pub setup: bool,
    /// Shorthand for M3AP Setup/Register successfulOutcome (`setupresp`, range/enum: `bool`).
    pub setupresp: bool,
    /// Optional APER-encoded ProtocolIE-Container payload (`iebytes`, range/enum: `hex bytes`).
    pub iebytes: Option<Vec<u8>>,
    /// Shorthand for MBMS Session Start (code 0) (`sessionstart`, range/enum: `bool`).
    pub sessionstart: bool,
    /// Shorthand for MBMS Session Stop (code 1) (`sessionstop`, range/enum: `bool`).
    pub sessionstop: bool,
    /// Shorthand for MBMS Session Update (code 2) (`sessionupdate`, range/enum: `bool`).
    pub sessionupdate: bool,
    /// Shorthand for M3Setup (code 5) (`m3setup`, range/enum: `bool`).
    pub m3setup: bool,
    /// Shorthand for MCEConfigurationUpdate (code 6) (`mceupd`, range/enum: `bool`).
    pub mceupd: bool,
    /// Optional Temporary Mobile Group Identity (`tmgi`, range/enum: `6 bytes hex`).
    pub tmgi: Option<Vec<u8>>,
}

impl<'a> M3apSpec<'a> {
    /// Applies a single parsed `m3ap` modifier onto this specification.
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
            ("sessionupdate", FieldVal::Flag) => self.sessionupdate = true,
            ("m3setup", FieldVal::Flag) => self.m3setup = true,
            ("mceupd", FieldVal::Flag) => self.mceupd = true,
            ("tmgi", FieldVal::Bytes(v)) => self.tmgi = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
