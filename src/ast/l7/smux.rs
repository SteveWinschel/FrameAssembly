//! SNMP Multiplex Protocol (SMUX) (`smux`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 1227 (SNMP MUX Protocol and MIB, IANA TCP 199). Layer: `L7` (`L7Tcp`).

use crate::ast::field_bag::FieldVal;

/// SNMP Multiplex Protocol (SMUX) (`smux`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SmuxSpec<'a> {
    /// SMUX ASN.1 BER PDU kind (`pdu`, range/enum: `open|close|rreq|rrsp|sout|get|getnext|response|set|trap`).
    pub pdu: Option<&'a str>,
    /// ClosePDU reason (0=goingDown, 1=unsupportedVersion, 2=packetFormat, 3=protocolError, 4=internalError, 5=authenticationFailure) (`reason`, range/enum: `0..=6`).
    pub reason: Option<u8>,
    /// OpenPDU version integer (0=version-1) (`smuxver`, range/enum: `0..=1`).
    pub smuxver: Option<u8>,
    /// OpenPDU identity OBJECT IDENTIFIER (`identity`, range/enum: `OID ASCII string`).
    pub identity: Option<&'a str>,
    /// OpenPDU description DisplayString (`descr`, range/enum: `0..127 ASCII chars`).
    pub descr: Option<&'a str>,
    /// OpenPDU password OCTET STRING (`passwd`, range/enum: `0..64 ASCII chars`).
    pub passwd: Option<&'a str>,
    /// RReqPDU subtree OID (`subtree`, range/enum: `OID ASCII string`).
    pub subtree: Option<&'a str>,
    /// RReqPDU priority (-1=default) (`priority`, range/enum: `-1..=2147483647`).
    pub priority: Option<i32>,
    /// RReqPDU operation (0=delete, 1=readOnly, 2=readWrite) (`operation`, range/enum: `0..=2`).
    pub operation: Option<u8>,
    /// SOutPDU commit flag (0=rollback, 1=commit) (`commit`, range/enum: `true|false`).
    pub commit: Option<bool>,
    /// SNMP PDU request-id when encapsulating SNMP ops (`reqid`, range/enum: `i32`).
    pub reqid: Option<i32>,
}

impl<'a> SmuxSpec<'a> {
    /// Applies a single parsed `smux` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("pdu", FieldVal::Str(v)) => self.pdu = Some(*v),
            ("reason", FieldVal::U64(v)) => {
                self.reason = Some(u8::try_from(*v).map_err(|_| "reason out of range")?)
            }
            ("smuxver", FieldVal::U64(v)) => {
                self.smuxver = Some(u8::try_from(*v).map_err(|_| "smuxver out of range")?)
            }
            ("identity", FieldVal::Str(v)) => self.identity = Some(*v),
            ("descr", FieldVal::Str(v)) => self.descr = Some(*v),
            ("passwd", FieldVal::Str(v)) => self.passwd = Some(*v),
            ("subtree", FieldVal::Str(v)) => self.subtree = Some(*v),
            ("priority", FieldVal::I64(v)) => {
                self.priority = Some(i32::try_from(*v).map_err(|_| "priority out of range")?)
            }
            ("operation", FieldVal::U64(v)) => {
                self.operation = Some(u8::try_from(*v).map_err(|_| "operation out of range")?)
            }
            ("commit", FieldVal::Bool(v)) => self.commit = Some(*v),
            ("commit", FieldVal::Flag) => self.commit = Some(true),
            ("reqid", FieldVal::I64(v)) => {
                self.reqid = Some(i32::try_from(*v).map_err(|_| "reqid out of range")?)
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
