//! Reliable Data Protocol (RFC 908/1151 RDP) (`rfc908rdp`) Abstract Syntax Tree definitions.
//!
//! Standard: RFC 908 / RFC 1151 (IANA 27). Layer: `L3` (`L3Raw`).

use crate::ast::field_bag::FieldVal;

/// Reliable Data Protocol (RFC 908/1151 RDP) (`rfc908rdp`) specification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rfc908rdpSpec {
    /// Flags (0x80=SYN, 0x40=ACK, 0x20=EACK, 0x10=RST, 0x08=NUL) (`flags`, range/enum: `0..255`).
    pub flags: Option<u8>,
    /// RDP version (1=RFC 908, 2=RFC 1151) (`version`, range/enum: `1..2`).
    pub version: Option<u8>,
    /// Header length in 16-bit words (RFC 1151) or octets (RFC 908) (`hdrlen`, range/enum: `9..255`).
    pub hdrlen: Option<u8>,
    /// Source RDP port (`rdpsport`, range/enum: `0..255`).
    pub rdpsport: Option<u8>,
    /// Destination RDP port (`rdpdport`, range/enum: `0..255`).
    pub rdpdport: Option<u8>,
    /// Data length in octets (`dlen`, range/enum: `0..65535`).
    pub dlen: Option<u16>,
    /// Sequence number (`seqnum`, range/enum: `0..4294967295`).
    pub seqnum: Option<u32>,
    /// Acknowledgment number (`rdpack`, range/enum: `0..4294967295`).
    pub rdpack: Option<u32>,
    /// One's complement checksum (auto when 0) (`checksum`, range/enum: `0..65535`).
    pub checksum: Option<u16>,
}

impl<'a> Rfc908rdpSpec {
    /// Applies a single parsed `rfc908rdp` modifier onto this specification.
    pub(crate) fn apply_mod(
        &mut self,
        name: &'static str,
        val: &FieldVal<'a>,
    ) -> Result<(), &'static str> {
        match (name, val) {
            ("flags", FieldVal::U64(v)) => {
                self.flags = Some(u8::try_from(*v).map_err(|_| "flags out of range")?);
            }
            ("version", FieldVal::U64(v)) => {
                self.version = Some(u8::try_from(*v).map_err(|_| "version out of range")?);
            }
            ("hdrlen", FieldVal::U64(v)) => {
                self.hdrlen = Some(u8::try_from(*v).map_err(|_| "hdrlen out of range")?);
            }
            ("rdpsport", FieldVal::U64(v)) => {
                self.rdpsport = Some(u8::try_from(*v).map_err(|_| "rdpsport out of range")?);
            }
            ("rdpdport", FieldVal::U64(v)) => {
                self.rdpdport = Some(u8::try_from(*v).map_err(|_| "rdpdport out of range")?);
            }
            ("dlen", FieldVal::U64(v)) => {
                self.dlen = Some(u16::try_from(*v).map_err(|_| "dlen out of range")?);
            }
            ("seqnum", FieldVal::U64(v)) => {
                self.seqnum = Some(u32::try_from(*v).map_err(|_| "seqnum out of range")?);
            }
            ("rdpack", FieldVal::U64(v)) => {
                self.rdpack = Some(u32::try_from(*v).map_err(|_| "rdpack out of range")?);
            }
            ("checksum", FieldVal::U64(v)) => {
                self.checksum = Some(u16::try_from(*v).map_err(|_| "checksum out of range")?);
            }
            _ => return Err("invalid modifier value"),
        }
        Ok(())
    }
}
