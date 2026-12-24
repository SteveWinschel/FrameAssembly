//! NTRIP v1/v2 GNSS Corrections (`ntrip`) Abstract Syntax Tree definitions.
//!
//! Standard: RTCM 10410.1 NTRIP v2 (<https://igs.bkg.bund.de/root_ftp/NTRIP/documentation/NtripDocumentation.pdf>). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// NTRIP v1/v2 GNSS Corrections (`ntrip`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NtripSpec<'a> {
    /// NTRIP request method (`method`, range/enum: `GET|SOURCE`).
    pub method: Option<&'a str>,
    /// Caster mountpoint (`mountpoint`, range/enum: `ASCII`).
    pub mountpoint: Option<&'a str>,
    /// Ntrip-Version header (`ntripver`, range/enum: `Ntrip/1.0|Ntrip/2.0`).
    pub ntripver: Option<&'a str>,
    /// User-Agent header (`useragent`, range/enum: `ASCII`).
    pub useragent: Option<&'a str>,
    /// HTTP Host header (`hosthdr`, range/enum: `hostname`).
    pub hosthdr: Option<&'a str>,
    /// HTTP/ICY response code (`status`, range/enum: `0..=599`).
    pub status: Option<u16>,
    /// RTCM 3.x binary stream bytes (`body`, range/enum: `0..4096 bytes`).
    pub body: Option<Vec<u8>>,
}

impl<'a> NtripSpec<'a> {
    /// Applies a single parsed `ntrip` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("method", FieldVal::Str(v)) => self.method = Some(*v),
            ("mountpoint", FieldVal::Str(v)) => self.mountpoint = Some(*v),
            ("ntripver", FieldVal::Str(v)) => self.ntripver = Some(*v),
            ("useragent", FieldVal::Str(v)) => self.useragent = Some(*v),
            ("hosthdr", FieldVal::Str(v)) => self.hosthdr = Some(*v),
            ("status", FieldVal::U64(v)) => {
                self.status = Some(u16::try_from(*v).map_err(|_| "status out of range")?);
            }
            ("body", FieldVal::Bytes(v)) => self.body = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
