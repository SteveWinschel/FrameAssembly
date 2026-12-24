//! RANAP User Adaptation (`rua`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 25.468. Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// RANAP User Adaptation (`rua`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RuaSpec<'a> {
    /// Encode RUA PDU choice=0 (initiatingMessage) (`initiating`, range/enum: `bool`).
    pub initiating: bool,
    /// Encode RUA PDU choice=1 (successfulOutcome) (`success`, range/enum: `bool`).
    pub success: bool,
    /// Encode RUA PDU choice=2 (unsuccessfulOutcome) (`unsuccess`, range/enum: `bool`).
    pub unsuccess: bool,
    /// ASN.1 elementary procedure code (`proccode`, range/enum: `0..255`).
    pub proccode: Option<u8>,
    /// PDU criticality value (2-bit PER) (`criticality`, range/enum: `reject|ignore|notify`).
    pub criticality: Option<&'a str>,
    /// Shorthand for RUA Reset procedure (`reset`, range/enum: `bool`).
    pub reset: bool,
    /// Shorthand for RUA ErrorIndication procedure (`errorind`, range/enum: `bool`).
    pub errorind: bool,
    /// Shorthand for RUA Setup/Register initiatingMessage (`setup`, range/enum: `bool`).
    pub setup: bool,
    /// Shorthand for RUA Setup/Register successfulOutcome (`setupresp`, range/enum: `bool`).
    pub setupresp: bool,
    /// Optional APER-encoded ProtocolIE-Container payload (`iebytes`, range/enum: `hex bytes`).
    pub iebytes: Option<Vec<u8>>,
    /// CN-DomainIndicator (CS or PS) (`cndomain`, range/enum: `cs|ps`).
    pub cndomain: Option<&'a str>,
    /// 24-bit RUA Context ID (`contextid`, range/enum: `0..16777215`).
    pub contextid: Option<u32>,
    /// Shorthand for DirectTransfer procedure (code 2) (`directxfer`, range/enum: `bool`).
    pub directxfer: bool,
    /// Shorthand for Disconnect procedure (code 3) (`disconnect`, range/enum: `bool`).
    pub disconnect: bool,
    /// Shorthand for ConnectionlessTransfer procedure (code 4) (`connless`, range/enum: `bool`).
    pub connless: bool,
}

impl<'a> RuaSpec<'a> {
    /// Applies a single parsed `rua` modifier onto this specification.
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
            ("cndomain", FieldVal::Str(v)) => self.cndomain = Some(*v),
            ("contextid", FieldVal::U64(v)) => {
                self.contextid = Some(u32::try_from(*v).map_err(|_| "contextid out of range")?)
            }
            ("directxfer", FieldVal::Flag) => self.directxfer = true,
            ("disconnect", FieldVal::Flag) => self.disconnect = true,
            ("connless", FieldVal::Flag) => self.connless = true,
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
