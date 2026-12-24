//! OMA UserPlane Location Protocol (SUPL) (`ulp`) Abstract Syntax Tree definitions.
//!
//! Standard: OMA SUPL v2.0 (ULP). Layer: `L7` (`L7DualTcpUdp`).

use crate::ast::field_bag::FieldVal;

/// OMA UserPlane Location Protocol (SUPL) (`ulp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UlpSpec<'a> {
    /// ULP major version (1 or 2) (`major`, range/enum: `0..255`).
    pub major: Option<u8>,
    /// ULP minor version (`minor`, range/enum: `0..255`).
    pub minor: Option<u8>,
    /// ULP service indicator (`servind`, range/enum: `0..255`).
    pub servind: Option<u8>,
    /// ULP message choice = SUPL INIT (0) (`suplinit`, range/enum: `bool`).
    pub suplinit: bool,
    /// ULP message choice = SUPL START (1) (`suplstart`, range/enum: `bool`).
    pub suplstart: bool,
    /// ULP message choice = SUPL RESPONSE (2) (`suplresp`, range/enum: `bool`).
    pub suplresp: bool,
    /// ULP message choice = SUPL POS INIT (3) (`suplposinit`, range/enum: `bool`).
    pub suplposinit: bool,
    /// ULP message choice = SUPL POS (4) (`suplpos`, range/enum: `bool`).
    pub suplpos: bool,
    /// ULP message choice = SUPL END (5) (`suplend`, range/enum: `bool`).
    pub suplend: bool,
    /// SET Session ID (`sessionid`, range/enum: `0..65535`).
    pub sessionid: Option<u16>,
    /// Optional MSISDN SET-ID (`msisdn`, range/enum: `digits`).
    pub msisdn: Option<&'a str>,
    /// Optional IMSI SET-ID (`imsi`, range/enum: `digits`).
    pub imsi: Option<&'a str>,
}

impl<'a> UlpSpec<'a> {
    /// Applies a single parsed `ulp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("major", FieldVal::U64(v)) => {
                self.major = Some(u8::try_from(*v).map_err(|_| "major out of range")?)
            }
            ("minor", FieldVal::U64(v)) => {
                self.minor = Some(u8::try_from(*v).map_err(|_| "minor out of range")?)
            }
            ("servind", FieldVal::U64(v)) => {
                self.servind = Some(u8::try_from(*v).map_err(|_| "servind out of range")?)
            }
            ("suplinit", FieldVal::Flag) => self.suplinit = true,
            ("suplstart", FieldVal::Flag) => self.suplstart = true,
            ("suplresp", FieldVal::Flag) => self.suplresp = true,
            ("suplposinit", FieldVal::Flag) => self.suplposinit = true,
            ("suplpos", FieldVal::Flag) => self.suplpos = true,
            ("suplend", FieldVal::Flag) => self.suplend = true,
            ("sessionid", FieldVal::U64(v)) => {
                self.sessionid = Some(u16::try_from(*v).map_err(|_| "sessionid out of range")?)
            }
            ("msisdn", FieldVal::Str(v)) => self.msisdn = Some(*v),
            ("imsi", FieldVal::Str(v)) => self.imsi = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
