//! LCS Application Protocol (`lcsap`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 29.171. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// LCS Application Protocol (`lcsap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LcsapSpec<'a> {
    /// Encode LCSAP PDU choice=0 (initiatingMessage) (`initiating`, range/enum: `bool`).
    pub initiating: bool,
    /// Encode LCSAP PDU choice=1 (successfulOutcome) (`success`, range/enum: `bool`).
    pub success: bool,
    /// Encode LCSAP PDU choice=2 (unsuccessfulOutcome) (`unsuccess`, range/enum: `bool`).
    pub unsuccess: bool,
    /// ASN.1 elementary procedure code (`proccode`, range/enum: `0..255`).
    pub proccode: Option<u8>,
    /// PDU criticality value (2-bit PER) (`criticality`, range/enum: `reject|ignore|notify`).
    pub criticality: Option<&'a str>,
    /// Shorthand for LCSAP Reset procedure (`reset`, range/enum: `bool`).
    pub reset: bool,
    /// Shorthand for LCSAP ErrorIndication procedure (`errorind`, range/enum: `bool`).
    pub errorind: bool,
    /// Shorthand for LCSAP Setup/Register initiatingMessage (`setup`, range/enum: `bool`).
    pub setup: bool,
    /// Shorthand for LCSAP Setup/Register successfulOutcome (`setupresp`, range/enum: `bool`).
    pub setupresp: bool,
    /// Optional APER-encoded ProtocolIE-Container payload (`iebytes`, range/enum: `hex bytes`).
    pub iebytes: Option<Vec<u8>>,
    /// Shorthand for Location-Request (code 0) (`locreq`, range/enum: `bool`).
    pub locreq: bool,
    /// Shorthand for Location-Abort (code 1) (`locabort`, range/enum: `bool`).
    pub locabort: bool,
    /// Shorthand for Connection-Oriented-Information (code 2) (`conoriented`, range/enum: `bool`).
    pub conoriented: bool,
    /// Shorthand for Connectionless-Information (code 3) (`conless`, range/enum: `bool`).
    pub conless: bool,
    /// Correlation-ID IE value (`corrid`, range/enum: `0..255`).
    pub corrid: Option<u8>,
    /// Subscriber IMSI (redacted in confidential mode) (`imsi`, range/enum: `digits`).
    pub imsi: Option<&'a str>,
}

impl<'a> LcsapSpec<'a> {
    /// Applies a single parsed `lcsap` modifier onto this specification.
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
            ("locreq", FieldVal::Flag) => self.locreq = true,
            ("locabort", FieldVal::Flag) => self.locabort = true,
            ("conoriented", FieldVal::Flag) => self.conoriented = true,
            ("conless", FieldVal::Flag) => self.conless = true,
            ("corrid", FieldVal::U64(v)) => {
                self.corrid = Some(u8::try_from(*v).map_err(|_| "corrid out of range")?)
            }
            ("imsi", FieldVal::Str(v)) => self.imsi = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
