//! Homa Low-Latency Datacenter Transport (`homa`) Abstract Syntax Tree definitions.
//!
//! Standard: draft-ousterhout-tsvwg-homa / Ousterhout HomaModule (IANA 146). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Homa Low-Latency Datacenter Transport (`homa`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HomaSpec {
    /// Homa source port (`hsport`, range/enum: `0..65535`).
    pub hsport: Option<u16>,
    /// Homa destination port (`hdport`, range/enum: `0..65535`).
    pub hdport: Option<u16>,
    /// TCP-compatible sequence number field (`hseq`, range/enum: `0..4294967295`).
    pub hseq: Option<u32>,
    /// Homa packet type (0x10=DATA, 0x11=GRANT, 0x12=RESEND, 0x17=NEED_ACK, 0x18=ACK) (`htype`, range/enum: `0x10..0x18`).
    pub htype: Option<u8>,
    /// TCP-compatible data offset/flags high byte (`doff`, range/enum: `0..255`).
    pub doff: Option<u8>,
    /// Homa flags byte (`hflags`, range/enum: `0..255`).
    pub hflags: Option<u8>,
    /// Window field (`hwindow`, range/enum: `0..65535`).
    pub hwindow: Option<u16>,
    /// Transport checksum (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
    /// 64-bit RPC sender identifier (`senderid`, range/enum: `0..18446744073709551615`).
    pub senderid: Option<u64>,
}

impl<'a> HomaSpec {
    /// Applies a single parsed `homa` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("hsport", FieldVal::U64(v)) => {
                self.hsport = Some(u16::try_from(*v).map_err(|_| "hsport out of range")?);
            }
            ("hdport", FieldVal::U64(v)) => {
                self.hdport = Some(u16::try_from(*v).map_err(|_| "hdport out of range")?);
            }
            ("hseq", FieldVal::U64(v)) => {
                self.hseq = Some(u32::try_from(*v).map_err(|_| "hseq out of range")?);
            }
            ("htype", FieldVal::U64(v)) => {
                self.htype = Some(u8::try_from(*v).map_err(|_| "htype out of range")?);
            }
            ("doff", FieldVal::U64(v)) => {
                self.doff = Some(u8::try_from(*v).map_err(|_| "doff out of range")?);
            }
            ("hflags", FieldVal::U64(v)) => {
                self.hflags = Some(u8::try_from(*v).map_err(|_| "hflags out of range")?);
            }
            ("hwindow", FieldVal::U64(v)) => {
                self.hwindow = Some(u16::try_from(*v).map_err(|_| "hwindow out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            ("senderid", FieldVal::U64(v)) => self.senderid = Some(*v),
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
