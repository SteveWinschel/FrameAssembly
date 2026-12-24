//! Mobile IPv6 Mobility Header (MIPv6) (`mipv6`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 6275 / RFC 5555 (UDP 5436). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Mobile IPv6 Mobility Header (MIPv6) (`mipv6`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Mipv6Spec {
    /// Next Header (59 = No Next) (`nexthdr`, range/enum: `0..255`).
    pub nexthdr: Option<u8>,
    /// Header Length in 8-byte units minus 1 (`hdrlen`, range/enum: `0..255`).
    pub hdrlen: Option<u8>,
    /// MH Type (0=BRR, 1=HoTI, 2=CoTI, 3=HoT, 4=CoT, 5=BU, 6=BA, 7=BE) (`mhtype`, range/enum: `0..16`).
    pub mhtype: Option<u8>,
    /// Shorthand for Binding Refresh Request (0) (`brr`, range/enum: `bool`).
    pub brr: Option<bool>,
    /// Shorthand for Home Test Init (1) (`hoti`, range/enum: `bool`).
    pub hoti: Option<bool>,
    /// Shorthand for Care-of Test Init (2) (`coti`, range/enum: `bool`).
    pub coti: Option<bool>,
    /// Shorthand for Binding Update (5) (`bu`, range/enum: `bool`).
    pub bu: Option<bool>,
    /// Shorthand for Binding Ack (6) (`ba`, range/enum: `bool`).
    pub ba: Option<bool>,
    /// Shorthand for Binding Error (7) (`be`, range/enum: `bool`).
    pub be: Option<bool>,
    /// Mobility Header checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// BU/BA sequence number (`seqno`, range/enum: `0..65535`).
    pub seqno: Option<u16>,
    /// BU Home Registration (H) flag (`homebit`, range/enum: `bool`).
    pub homebit: Option<bool>,
    /// BU/BA lifetime (4s units) (`lifetime`, range/enum: `0..65535`).
    pub lifetime: Option<u16>,
}

impl<'a> Mipv6Spec {
    /// Applies a single parsed `mipv6` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("nexthdr", FieldVal::U64(v)) => {
                self.nexthdr = Some(u8::try_from(*v).map_err(|_| "nexthdr out of range")?)
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?)
            }
            ("mhtype", FieldVal::U64(v)) => {
                self.mhtype = Some(u8::try_from(*v).map_err(|_| "mhtype out of range")?)
            }
            ("brr", FieldVal::Bool(v)) => self.brr = Some(*v),
            ("brr", FieldVal::Flag) => self.brr = Some(true),
            ("hoti", FieldVal::Bool(v)) => self.hoti = Some(*v),
            ("hoti", FieldVal::Flag) => self.hoti = Some(true),
            ("coti", FieldVal::Bool(v)) => self.coti = Some(*v),
            ("coti", FieldVal::Flag) => self.coti = Some(true),
            ("bu", FieldVal::Bool(v)) => self.bu = Some(*v),
            ("bu", FieldVal::Flag) => self.bu = Some(true),
            ("ba", FieldVal::Bool(v)) => self.ba = Some(*v),
            ("ba", FieldVal::Flag) => self.ba = Some(true),
            ("be", FieldVal::Bool(v)) => self.be = Some(*v),
            ("be", FieldVal::Flag) => self.be = Some(true),
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?)
            }
            ("seqno", FieldVal::U64(v)) => {
                self.seqno = Some(u16::try_from(*v).map_err(|_| "seqno out of range")?)
            }
            ("homebit", FieldVal::Bool(v)) => self.homebit = Some(*v),
            ("homebit", FieldVal::Flag) => self.homebit = Some(true),
            ("lifetime", FieldVal::U64(v)) => {
                self.lifetime = Some(u16::try_from(*v).map_err(|_| "lifetime out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
