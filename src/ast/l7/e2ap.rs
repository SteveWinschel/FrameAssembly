//! O-RAN E2 Application Protocol (`e2ap`) Abstract Syntax Tree definitions.
//!
//! Standard: O-RAN.WG3.E2AP. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// O-RAN E2 Application Protocol (`e2ap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct E2apSpec<'a> {
    /// Encode E2AP PDU choice=0 (initiatingMessage) (`initiating`, range/enum: `bool`).
    pub initiating: bool,
    /// Encode E2AP PDU choice=1 (successfulOutcome) (`success`, range/enum: `bool`).
    pub success: bool,
    /// Encode E2AP PDU choice=2 (unsuccessfulOutcome) (`unsuccess`, range/enum: `bool`).
    pub unsuccess: bool,
    /// ASN.1 elementary procedure code (`proccode`, range/enum: `0..255`).
    pub proccode: Option<u8>,
    /// PDU criticality value (2-bit PER) (`criticality`, range/enum: `reject|ignore|notify`).
    pub criticality: Option<&'a str>,
    /// Shorthand for E2AP Reset procedure (`reset`, range/enum: `bool`).
    pub reset: bool,
    /// Shorthand for E2AP ErrorIndication procedure (`errorind`, range/enum: `bool`).
    pub errorind: bool,
    /// Shorthand for E2AP Setup/Register initiatingMessage (`setup`, range/enum: `bool`).
    pub setup: bool,
    /// Shorthand for E2AP Setup/Register successfulOutcome (`setupresp`, range/enum: `bool`).
    pub setupresp: bool,
    /// Optional APER-encoded ProtocolIE-Container payload (`iebytes`, range/enum: `hex bytes`).
    pub iebytes: Option<Vec<u8>>,
    /// Shorthand for E2setup (code 1) (`e2setup`, range/enum: `bool`).
    pub e2setup: bool,
    /// Shorthand for RICsubscription (code 8) (`ricsub`, range/enum: `bool`).
    pub ricsub: bool,
    /// Shorthand for RICindication (code 5) (`ricind`, range/enum: `bool`).
    pub ricind: bool,
    /// Shorthand for RICcontrol (code 4) (`ricctrl`, range/enum: `bool`).
    pub ricctrl: bool,
    /// RICrequestID requestor value (`ricreqid`, range/enum: `0..65535`).
    pub ricreqid: Option<u16>,
    /// RANfunctionID value (`ranfuncid`, range/enum: `0..4095`).
    pub ranfuncid: Option<u16>,
}

impl<'a> E2apSpec<'a> {
    /// Applies a single parsed `e2ap` modifier onto this specification.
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
            ("e2setup", FieldVal::Flag) => self.e2setup = true,
            ("ricsub", FieldVal::Flag) => self.ricsub = true,
            ("ricind", FieldVal::Flag) => self.ricind = true,
            ("ricctrl", FieldVal::Flag) => self.ricctrl = true,
            ("ricreqid", FieldVal::U64(v)) => {
                self.ricreqid = Some(u16::try_from(*v).map_err(|_| "ricreqid out of range")?)
            }
            ("ranfuncid", FieldVal::U64(v)) => {
                self.ranfuncid = Some(u16::try_from(*v).map_err(|_| "ranfuncid out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
