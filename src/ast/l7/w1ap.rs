//! 3GPP W1AP (NG-RAN ng-eNB CU-DU) (`w1ap`) Abstract Syntax Tree definitions.
//!
//! Standard: 3GPP TS 37.473 (<https://www.3gpp.org/ftp/Specs/archive/37_series/37.473/>). Layer: `L7` (`L7Sctp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// 3GPP W1AP (NG-RAN ng-eNB CU-DU) (`w1ap`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct W1apSpec {
    /// ASN.1 APER CHOICE (0=initiatingMessage, 1=successfulOutcome, 2=unsuccessfulOutcome) (`pdukind`, range/enum: `0..=2`).
    pub pdukind: Option<u8>,
    /// TS 37.473 procedureCode (`proccode`, range/enum: `0..=63`).
    pub proccode: Option<u8>,
    /// 0=reject, 1=ignore, 2=notify (`criticality`, range/enum: `0..=2`).
    pub criticality: Option<u8>,
    /// APER-encoded ProtocolIEs (`ies`, range/enum: `0..4096 bytes`).
    pub ies: Option<Vec<u8>>,
}

impl<'a> W1apSpec {
    /// Applies a single parsed `w1ap` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pdukind", FieldVal::U64(v)) => {
                self.pdukind = Some(u8::try_from(*v).map_err(|_| "pdukind out of range")?);
            }
            ("proccode", FieldVal::U64(v)) => {
                self.proccode = Some(u8::try_from(*v).map_err(|_| "proccode out of range")?);
            }
            ("criticality", FieldVal::U64(v)) => {
                self.criticality = Some(u8::try_from(*v).map_err(|_| "criticality out of range")?);
            }
            ("ies", FieldVal::Bytes(v)) => self.ies = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
