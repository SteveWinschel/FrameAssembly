//! Home Node B Application Part (`hnbap`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 25.469. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Home Node B Application Part (`hnbap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HnbapSpec<'a> {
    /// Encode HNBAP PDU choice=0 (initiatingMessage) (`initiating`, range/enum: `bool`).
    pub initiating: bool,
    /// Encode HNBAP PDU choice=1 (successfulOutcome) (`success`, range/enum: `bool`).
    pub success: bool,
    /// Encode HNBAP PDU choice=2 (unsuccessfulOutcome) (`unsuccess`, range/enum: `bool`).
    pub unsuccess: bool,
    /// ASN.1 elementary procedure code (`proccode`, range/enum: `0..255`).
    pub proccode: Option<u8>,
    /// PDU criticality value (2-bit PER) (`criticality`, range/enum: `reject|ignore|notify`).
    pub criticality: Option<&'a str>,
    /// Shorthand for HNBAP Reset procedure (`reset`, range/enum: `bool`).
    pub reset: bool,
    /// Shorthand for HNBAP ErrorIndication procedure (`errorind`, range/enum: `bool`).
    pub errorind: bool,
    /// Shorthand for HNBAP Setup/Register initiatingMessage (`setup`, range/enum: `bool`).
    pub setup: bool,
    /// Shorthand for HNBAP Setup/Register successfulOutcome (`setupresp`, range/enum: `bool`).
    pub setupresp: bool,
    /// Optional APER-encoded ProtocolIE-Container payload (`iebytes`, range/enum: `hex bytes`).
    pub iebytes: Option<Vec<u8>>,
    /// Home Node B Identity string (for future full IE builder) (`hnbid`, range/enum: `UTF-8`).
    pub hnbid: Option<&'a str>,
    /// PLMN MCC+MNC identity (`plmn`, range/enum: `5-6 digits`).
    pub plmn: Option<&'a str>,
    /// 28-bit Cell Identity (`cellid`, range/enum: `0..268435455`).
    pub cellid: Option<u32>,
    /// Location Area Code (`lac`, range/enum: `0..65535`).
    pub lac: Option<u16>,
    /// Routing Area Code (`rac`, range/enum: `0..255`).
    pub rac: Option<u8>,
}

impl<'a> HnbapSpec<'a> {
    /// Applies a single parsed `hnbap` modifier onto this specification.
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
            ("hnbid", FieldVal::Str(v)) => self.hnbid = Some(*v),
            ("plmn", FieldVal::Str(v)) => self.plmn = Some(*v),
            ("cellid", FieldVal::U64(v)) => {
                self.cellid = Some(u32::try_from(*v).map_err(|_| "cellid out of range")?)
            }
            ("lac", FieldVal::U64(v)) => {
                self.lac = Some(u16::try_from(*v).map_err(|_| "lac out of range")?)
            }
            ("rac", FieldVal::U64(v)) => {
                self.rac = Some(u8::try_from(*v).map_err(|_| "rac out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
