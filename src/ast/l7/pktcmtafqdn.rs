//! PacketCable MTA FQDN Exchange (`pktcmtafqdn`) Abstract Syntax Tree definitions.
//!
//! Standard: PacketCable PKT-SP-SEC. Layer: `L7` (`L7Udp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;
use core::net::IpAddr;

/// PacketCable MTA FQDN Exchange (`pktcmtafqdn`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PktcmtafqdnSpec<'a> {
    /// Kerberos application tag (0x6A=AP-REQ app 10, 0x6B=AP-REP app 11) (`apptag`, range/enum: `0x6A|0x6B`).
    pub apptag: Option<u8>,
    /// Send MTAFQDN KRB-AP-REQ (`apreq`, range/enum: `bool`).
    pub apreq: bool,
    /// Send MTAFQDN KRB-AP-REP (`aprep`, range/enum: `bool`).
    pub aprep: bool,
    /// Optional MTA FQDN payload (`fqdn`, range/enum: `FQDN`).
    pub fqdn: Option<&'a str>,
    /// Optional Kerberos realm (`realm`, range/enum: `ASCII`).
    pub realm: Option<&'a str>,
    /// Optional MTA IP address (`mtaip`, range/enum: `IPv4`).
    pub mtaip: Option<IpAddr>,
    /// Optional MTA MAC address (`mtamac`, range/enum: `MAC`).
    pub mtamac: Option<[u8; 6]>,
    /// Optional correlation identifier (`corrid`, range/enum: `0..4294967295`).
    pub corrid: Option<u32>,
    /// Embedded Kerberos AP-REQ/AP-REP bytes (`krbbytes`, range/enum: `hex bytes`).
    pub krbbytes: Option<Vec<u8>>,
    /// MTAFQDN message version metadata (`msgver`, range/enum: `0..255`).
    pub msgver: Option<u8>,
}

impl<'a> PktcmtafqdnSpec<'a> {
    /// Applies a single parsed `pktcmtafqdn` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("apptag", FieldVal::U64(v)) => {
                self.apptag = Some(u8::try_from(*v).map_err(|_| "apptag out of range")?)
            }
            ("apreq", FieldVal::Flag) => self.apreq = true,
            ("aprep", FieldVal::Flag) => self.aprep = true,
            ("fqdn", FieldVal::Str(v)) => self.fqdn = Some(*v),
            ("realm", FieldVal::Str(v)) => self.realm = Some(*v),
            ("mtaip", FieldVal::Ip(v)) => self.mtaip = Some(*v),
            ("mtamac", FieldVal::Mac(v)) => self.mtamac = Some(*v),
            ("corrid", FieldVal::U64(v)) => {
                self.corrid = Some(u32::try_from(*v).map_err(|_| "corrid out of range")?)
            }
            ("krbbytes", FieldVal::Bytes(v)) => self.krbbytes = Some(v.clone()),
            ("msgver", FieldVal::U64(v)) => {
                self.msgver = Some(u8::try_from(*v).map_err(|_| "msgver out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
