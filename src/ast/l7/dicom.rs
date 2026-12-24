//! DICOM Upper Layer Protocol (`dicom`) Abstract Syntax Tree definitions.
//!
//! Standard: ISO 12052 / NEMA PS3.8 (DICOM, IANA TCP 104). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// DICOM Upper Layer Protocol (`dicom`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DicomSpec<'a> {
    /// Upper Layer PDU type (1=A-ASSOCIATE-RQ, 2=AC, 3=RJ, 4=P-DATA-TF, 5=A-RELEASE-RQ, 6=RP, 7=A-ABORT) (`pdutype`, range/enum: `1..=7`).
    pub pdutype: Option<u8>,
    /// Protocol version bitmask (0x0001 = v1) (`dicomver`, range/enum: `1..=1`).
    pub dicomver: Option<u16>,
    /// Called AE Title (space-padded to 16 bytes) (`calledae`, range/enum: `1..16 ASCII chars`).
    pub calledae: Option<&'a str>,
    /// Calling AE Title (space-padded to 16 bytes) (`callingae`, range/enum: `1..16 ASCII chars`).
    pub callingae: Option<&'a str>,
    /// Application Context Item (0x10) UID (`appctx`, range/enum: `OID ASCII string`).
    pub appctx: Option<&'a str>,
    /// Presentation Context ID (odd) (`pcid`, range/enum: `1..=255`).
    pub pcid: Option<u8>,
    /// Abstract Syntax SOP Class UID (default Verification 1.2.840.10008.1.1) (`abstractsyntax`, range/enum: `OID ASCII string`).
    pub abstractsyntax: Option<&'a str>,
    /// Transfer Syntax UID (default Implicit VR LE 1.2.840.10008.1.2) (`transfersyntax`, range/enum: `OID ASCII string`).
    pub transfersyntax: Option<&'a str>,
    /// Maximum Length sub-item (0x51) (`maxpdu`, range/enum: `0..=4294967295`).
    pub maxpdu: Option<u32>,
    /// Implementation Class UID sub-item (0x52) (`impluid`, range/enum: `OID ASCII string`).
    pub impluid: Option<&'a str>,
    /// Optional Implementation Version Name sub-item (0x55) (`implver`, range/enum: `0..16 ASCII chars`).
    pub implver: Option<&'a str>,
    /// Result byte for A-ASSOCIATE-RJ (1=permanent, 2=transient) (`rejectresult`, range/enum: `1..=2`).
    pub rejectresult: Option<u8>,
    /// Reason byte for A-ABORT (`abortreason`, range/enum: `0..=6`).
    pub abortreason: Option<u8>,
}

impl<'a> DicomSpec<'a> {
    /// Applies a single parsed `dicom` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pdutype", FieldVal::U64(v)) => {
                self.pdutype = Some(u8::try_from(*v).map_err(|_| "pdutype out of range")?)
            }
            ("dicomver", FieldVal::U64(v)) => {
                self.dicomver = Some(u16::try_from(*v).map_err(|_| "dicomver out of range")?)
            }
            ("calledae", FieldVal::Str(v)) => self.calledae = Some(*v),
            ("callingae", FieldVal::Str(v)) => self.callingae = Some(*v),
            ("appctx", FieldVal::Str(v)) => self.appctx = Some(*v),
            ("pcid", FieldVal::U64(v)) => {
                self.pcid = Some(u8::try_from(*v).map_err(|_| "pcid out of range")?)
            }
            ("abstractsyntax", FieldVal::Str(v)) => self.abstractsyntax = Some(*v),
            ("transfersyntax", FieldVal::Str(v)) => self.transfersyntax = Some(*v),
            ("maxpdu", FieldVal::U64(v)) => {
                self.maxpdu = Some(u32::try_from(*v).map_err(|_| "maxpdu out of range")?)
            }
            ("impluid", FieldVal::Str(v)) => self.impluid = Some(*v),
            ("implver", FieldVal::Str(v)) => self.implver = Some(*v),
            ("rejectresult", FieldVal::U64(v)) => {
                self.rejectresult = Some(u8::try_from(*v).map_err(|_| "rejectresult out of range")?)
            }
            ("abortreason", FieldVal::U64(v)) => {
                self.abortreason = Some(u8::try_from(*v).map_err(|_| "abortreason out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
