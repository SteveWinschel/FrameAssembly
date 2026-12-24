//! Certificate Management Protocol (PKIX-CMP) (`cmp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 4210 / RFC 6712 (IANA TCP 829). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;
use alloc::vec::Vec;

/// Certificate Management Protocol (PKIX-CMP) (`cmp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CmpSpec<'a> {
    /// RFC 6712 TCP-transport message type (0=pkiMsg, 1=pollRep, 2=pollReq, 3=negPollRep, 5=finRep, 6=errorMsgRep) (`tcpmsgtype`, range/enum: `0|1|2|3|5|6`).
    pub tcpmsgtype: Option<u8>,
    /// PKIHeader pvno (2=CMPv2, 3=CMPv3) (`pvno`, range/enum: `1|2|3`).
    pub pvno: Option<u8>,
    /// PKIBody tag (0=ir, 1=ip, 2=cr, 3=cp, 7=kur, 11=rr, 19=pkiconf, 23=error, 25=pollReq) (`bodytype`, range/enum: `0..26`).
    pub bodytype: Option<u8>,
    /// PKIHeader sender DirectoryName CN (`senderdn`, range/enum: `utf8`).
    pub senderdn: Option<&'a str>,
    /// PKIHeader recipient DirectoryName CN (`recipientdn`, range/enum: `utf8`).
    pub recipientdn: Option<&'a str>,
    /// PKIHeader transactionID octet string (`txid`, range/enum: `bytes`).
    pub txid: Option<Vec<u8>>,
    /// PKIHeader senderNonce octet string (`sendernonce`, range/enum: `bytes`).
    pub sendernonce: Option<Vec<u8>>,
    /// PKIHeader recipNonce octet string (`recipnonce`, range/enum: `bytes`).
    pub recipnonce: Option<Vec<u8>>,
    /// PKIHeader freeText UTF8String (`freetext`, range/enum: `utf8`).
    pub freetext: Option<&'a str>,
    /// PKIStatus value (0=accepted, 2=rejection, 3=waiting) (`pkistatus`, range/enum: `0..6`).
    pub pkistatus: Option<u8>,
    /// Poll request/response reference number (`pollref`, range/enum: `0..4294967295`).
    pub pollref: Option<u32>,
    /// Raw ASN.1 DER PKIMessage override (`pkider`, range/enum: `bytes`).
    pub pkider: Option<Vec<u8>>,
}

impl<'a> CmpSpec<'a> {
    /// Applies a single parsed `cmp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("tcpmsgtype", FieldVal::U64(v)) => {
                self.tcpmsgtype = Some(u8::try_from(*v).map_err(|_| "tcpmsgtype out of range")?)
            }
            ("pvno", FieldVal::U64(v)) => {
                self.pvno = Some(u8::try_from(*v).map_err(|_| "pvno out of range")?)
            }
            ("bodytype", FieldVal::U64(v)) => {
                self.bodytype = Some(u8::try_from(*v).map_err(|_| "bodytype out of range")?)
            }
            ("senderdn", FieldVal::Str(v)) => self.senderdn = Some(*v),
            ("recipientdn", FieldVal::Str(v)) => self.recipientdn = Some(*v),
            ("txid", FieldVal::Bytes(v)) => self.txid = Some(v.clone()),
            ("sendernonce", FieldVal::Bytes(v)) => self.sendernonce = Some(v.clone()),
            ("recipnonce", FieldVal::Bytes(v)) => self.recipnonce = Some(v.clone()),
            ("freetext", FieldVal::Str(v)) => self.freetext = Some(*v),
            ("pkistatus", FieldVal::U64(v)) => {
                self.pkistatus = Some(u8::try_from(*v).map_err(|_| "pkistatus out of range")?)
            }
            ("pollref", FieldVal::U64(v)) => {
                self.pollref = Some(u32::try_from(*v).map_err(|_| "pollref out of range")?)
            }
            ("pkider", FieldVal::Bytes(v)) => self.pkider = Some(v.clone()),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
