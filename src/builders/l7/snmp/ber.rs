//! Bounded, iterative, zero-dependency ASN.1 BER codec for SNMPv1, SNMPv2c, and SNMPv3.
//!
//! This module replaces `rasn`, `rasn-smi`, and `rasn-snmp` with a pure-Rust encoder and decoder
//! covering RFC 1155/1157 (SMIv1/SNMPv1), RFC 1901/2578/3416 (SMIv2/SNMPv2c), and RFC 3412/3414
//! (SNMPv3 USM `Message`, `HeaderData`, `USMSecurityParameters`, and `ScopedPDU`).
//!
//! All decoding routines enforce strict defensive bounds without recursion:
//! - Maximum nesting depth [`MAX_BER_DEPTH`] (`32`) and element budget [`MAX_BER_ELEMENTS`]
//!   (`4096`), shared across outer messages, inner `USMSecurityParameters` octet strings, and
//!   plaintext or decrypted `ScopedPDU` payloads.
//! - Rejection of indefinite length (`0x80`), reserved length (`0xFF`), length-of-length `> 4`,
//!   truncated slices, non-minimal two's-complement integers, overlong `0x80` VLQ OID arcs,
//!   invalid OID root arcs (`first > 2` or `first < 2 && second >= 40`), non-empty `NULL`/exception
//!   values, `IpAddress` length `!= 4`, and RFC 3412 `priv`-without-`auth` `msgFlags`.
//! - Stack-based integer and length encoding/decoding with zero `BigInt` string allocations.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::error::Error;
use core::fmt;

/// Maximum permitted ASN.1 BER TLV nesting depth across message and encapsulated payloads.
pub const MAX_BER_DEPTH: usize = 32;

/// Maximum permitted ASN.1 BER TLV element count across message and encapsulated payloads.
pub const MAX_BER_ELEMENTS: usize = 4096;

/// ASN.1 Universal `INTEGER` tag (`0x02`).
pub const TAG_INTEGER: u8 = 0x02;
/// ASN.1 Universal `OCTET STRING` tag (`0x04`).
pub const TAG_OCTET_STRING: u8 = 0x04;
/// ASN.1 Universal `NULL` tag (`0x05`).
pub const TAG_NULL: u8 = 0x05;
/// ASN.1 Universal `OBJECT IDENTIFIER` tag (`0x06`).
pub const TAG_OBJECT_IDENTIFIER: u8 = 0x06;
/// ASN.1 Universal constructed `SEQUENCE` tag (`0x30`).
pub const TAG_SEQUENCE: u8 = 0x30;

/// SMI `IpAddress` tag (`[APPLICATION 0] IMPLICIT OCTET STRING (SIZE(4))`, `0x40`).
pub const TAG_IP_ADDRESS: u8 = 0x40;
/// SMI `Counter32` tag (`[APPLICATION 1]`, `0x41`).
pub const TAG_COUNTER32: u8 = 0x41;
/// SMI `Gauge32` / `Unsigned32` tag (`[APPLICATION 2]`, `0x42`).
pub const TAG_GAUGE32: u8 = 0x42;
/// SMI `TimeTicks` tag (`[APPLICATION 3]`, `0x43`).
pub const TAG_TIMETICKS: u8 = 0x43;
/// SMI `Opaque` tag (`[APPLICATION 4]`, `0x44`).
pub const TAG_OPAQUE: u8 = 0x44;
/// SMIv2 `Counter64` tag (`[APPLICATION 6]`, `0x46`).
pub const TAG_COUNTER64: u8 = 0x46;

/// SNMPv2/v3 VarBind exception tag `noSuchObject` (`[0] IMPLICIT NULL`, `0x80`).
pub const TAG_NO_SUCH_OBJECT: u8 = 0x80;
/// SNMPv2/v3 VarBind exception tag `noSuchInstance` (`[1] IMPLICIT NULL`, `0x81`).
pub const TAG_NO_SUCH_INSTANCE: u8 = 0x81;
/// SNMPv2/v3 VarBind exception tag `endOfMibView` (`[2] IMPLICIT NULL`, `0x82`).
pub const TAG_END_OF_MIB_VIEW: u8 = 0x82;

/// SNMP `GetRequest-PDU` tag (`[0]`, `0xA0`).
pub const TAG_GET_REQUEST: u8 = 0xA0;
/// SNMP `GetNextRequest-PDU` tag (`[1]`, `0xA1`).
pub const TAG_GET_NEXT_REQUEST: u8 = 0xA1;
/// SNMP `GetResponse-PDU` / `Response-PDU` tag (`[2]`, `0xA2`).
pub const TAG_RESPONSE: u8 = 0xA2;
/// SNMP `SetRequest-PDU` tag (`[3]`, `0xA3`).
pub const TAG_SET_REQUEST: u8 = 0xA3;
/// SNMPv1 `Trap-PDU` tag (`[4]`, `0xA4`).
pub const TAG_V1_TRAP: u8 = 0xA4;
/// SNMPv2/v3 `GetBulkRequest-PDU` tag (`[5]`, `0xA5`).
pub const TAG_GET_BULK_REQUEST: u8 = 0xA5;
/// SNMPv2/v3 `InformRequest-PDU` tag (`[6]`, `0xA6`).
pub const TAG_INFORM_REQUEST: u8 = 0xA6;
/// SNMPv2/v3 `SNMPv2-Trap-PDU` tag (`[7]`, `0xA7`).
pub const TAG_V2_TRAP: u8 = 0xA7;
/// SNMPv2/v3 `Report-PDU` tag (`[8]`, `0xA8`).
pub const TAG_REPORT: u8 = 0xA8;

/// Errors returned by bounded ASN.1 BER encoding and decoding operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BerError {
    /// Input buffer ended before the expected tag, length, or value bytes.
    Truncated,
    /// Encountered BER indefinite length marker (`0x80`), which SNMP forbids.
    IndefiniteLength,
    /// Encountered reserved BER length octet (`0xFF`).
    ReservedLength,
    /// Encountered definite long-form length using more than 4 length octets.
    LengthTooLong,
    /// Length calculation overflowed `usize` or `u32`.
    LengthOverflow,
    /// TLV nesting depth exceeded [`MAX_BER_DEPTH`].
    MaxDepthExceeded,
    /// Total TLV element count exceeded [`MAX_BER_ELEMENTS`].
    MaxElementsExceeded,
    /// Encountered a BER tag different from what the schema required.
    UnexpectedTag {
        /// Expected BER identifier octet.
        expected: u8,
        /// Actual BER identifier octet found in input.
        found: u8,
    },
    /// Trailing bytes remained when the caller required an exact single TLV.
    TrailingData,
    /// Integer content was empty, non-minimal, or negative where unsigned was required.
    InvalidInteger,
    /// Integer value did not fit in the target Rust primitive type.
    IntegerOverflow,
    /// `NULL` or SMIv2 exception value had a non-zero content length.
    InvalidNullLength,
    /// SMI `IpAddress` (`0x40`) content length was not exactly 4 octets.
    InvalidIpAddressLength(usize),
    /// OID was malformed, truncated, used overlong `0x80` VLQ, or had invalid root arcs.
    InvalidOid,
    /// SNMPv3 `msgFlags` was not 1 byte, set `priv` without `auth`, or mismatched `scopedPDU` tag.
    InvalidMsgFlags,
    /// Encountered an unsupported or version-mismatched SNMP PDU tag.
    InvalidPduTag(u8),
}

impl fmt::Display for BerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated ASN.1 BER input"),
            Self::IndefiniteLength => f.write_str("BER indefinite length (0x80) is not allowed"),
            Self::ReservedLength => f.write_str("BER reserved length (0xFF) is not allowed"),
            Self::LengthTooLong => f.write_str("BER length-of-length exceeds 4 octets"),
            Self::LengthOverflow => f.write_str("BER length overflow"),
            Self::MaxDepthExceeded => {
                write!(f, "BER nesting depth exceeded limit ({MAX_BER_DEPTH})")
            }
            Self::MaxElementsExceeded => {
                write!(f, "BER element count exceeded limit ({MAX_BER_ELEMENTS})")
            }
            Self::UnexpectedTag { expected, found } => {
                write!(
                    f,
                    "unexpected BER tag 0x{found:02X}, expected 0x{expected:02X}"
                )
            }
            Self::TrailingData => f.write_str("unexpected trailing bytes after BER message"),
            Self::InvalidInteger => f.write_str("invalid or non-minimal BER integer"),
            Self::IntegerOverflow => f.write_str("BER integer overflow"),
            Self::InvalidNullLength => f.write_str("BER NULL/exception value must be empty"),
            Self::InvalidIpAddressLength(len) => {
                write!(f, "invalid SMI IpAddress length {len} (expected 4)")
            }
            Self::InvalidOid => f.write_str("invalid ASN.1 OBJECT IDENTIFIER"),
            Self::InvalidMsgFlags => f.write_str("invalid SNMPv3 msgFlags (RFC 3412)"),
            Self::InvalidPduTag(tag) => write!(f, "unsupported SNMP PDU tag 0x{tag:02X}"),
        }
    }
}

impl Error for BerError {}

/// Validated ASN.1 `OBJECT IDENTIFIER` composed of `u32` subidentifier arcs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Oid(Vec<u32>);

impl Oid {
    /// Constructs a validated [`Oid`], rejecting fewer than 2 arcs or invalid X.690 root arcs.
    pub fn new(arcs: Vec<u32>) -> Result<Self, BerError> {
        let Some(&first) = arcs.first() else {
            return Err(BerError::InvalidOid);
        };
        let Some(&second) = arcs.get(1) else {
            return Err(BerError::InvalidOid);
        };
        if first > 2 || (first < 2 && second >= 40) {
            return Err(BerError::InvalidOid);
        }
        Ok(Self(arcs))
    }

    /// Parses a dot-notation OID string (with optional leading `.`) into a validated [`Oid`].
    pub fn parse_str(oid_str: &str) -> Result<Self, BerError> {
        let trimmed = oid_str.strip_prefix('.').unwrap_or(oid_str);
        if trimmed.is_empty() {
            return Err(BerError::InvalidOid);
        }
        let mut arcs = Vec::new();
        for seg in trimmed.split('.') {
            if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
                return Err(BerError::InvalidOid);
            }
            let val = seg.parse::<u32>().map_err(|_| BerError::InvalidOid)?;
            arcs.push(val);
        }
        Self::new(arcs)
    }

    /// Returns the numeric subidentifier arcs of this OID.
    pub fn arcs(&self) -> &[u32] {
        &self.0
    }

    /// Formats this OID as a canonical dot-separated decimal string.
    pub fn to_dotted(&self) -> String {
        use core::fmt::Write as _;
        let mut out = String::with_capacity(self.0.len().saturating_mul(2));
        for (idx, arc) in self.0.iter().enumerate() {
            if idx > 0 {
                out.push('.');
            }
            let _ = write!(out, "{arc}");
        }
        out
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, arc) in self.0.iter().enumerate() {
            if idx > 0 {
                f.write_str(".")?;
            }
            write!(f, "{arc}")?;
        }
        Ok(())
    }
}

/// SMIv1 variable binding value types (RFC 1155 / RFC 1157).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmiV1Value {
    /// ASN.1 `NULL` (`0x05`).
    Null,
    /// Signed integer (`INTEGER`, `0x02`).
    Integer(i64),
    /// Byte string (`OCTET STRING`, `0x04`).
    OctetString(Vec<u8>),
    /// Object identifier (`OBJECT IDENTIFIER`, `0x06`).
    ObjectId(Oid),
    /// IPv4 address (`IpAddress`, `[APPLICATION 0]`, `0x40`, exact length 4).
    IpAddress([u8; 4]),
    /// 32-bit wrapping counter (`Counter`, `[APPLICATION 1]`, `0x41`).
    Counter32(u32),
    /// 32-bit non-wrapping gauge (`Gauge`, `[APPLICATION 2]`, `0x42`).
    Gauge32(u32),
    /// 32-bit hundredths-of-a-second uptime (`TimeTicks`, `[APPLICATION 3]`, `0x43`).
    TimeTicks(u32),
    /// Arbitrary wrapped bytes (`Opaque`, `[APPLICATION 4]`, `0x44`).
    Opaque(Vec<u8>),
}

/// Single SNMPv1 variable binding (`VarBind`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmpV1VarBind {
    /// Variable object identifier.
    pub name: Oid,
    /// Variable SMIv1 value.
    pub value: SmiV1Value,
}

/// SNMPv1 request/response PDU body (`GetRequest`, `GetNextRequest`, `GetResponse`, `SetRequest`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmpV1Pdu {
    /// Request correlation identifier.
    pub request_id: i64,
    /// Error status code.
    pub error_status: i64,
    /// 1-based failing variable index.
    pub error_index: i64,
    /// Ordered variable bindings.
    pub variable_bindings: Vec<SnmpV1VarBind>,
}

/// SNMPv1 `Trap-PDU` body (RFC 1157 §4.1.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmpV1TrapPdu {
    /// Managing enterprise OID.
    pub enterprise: Oid,
    /// Agent IPv4 address (`[APPLICATION 0]`, exact length 4).
    pub agent_addr: [u8; 4],
    /// Generic trap type (`0..=6`).
    pub generic_trap: i64,
    /// Enterprise-specific trap code.
    pub specific_trap: i64,
    /// Agent uptime in hundredths of a second (`TimeTicks`).
    pub time_stamp: u32,
    /// Ordered variable bindings.
    pub variable_bindings: Vec<SnmpV1VarBind>,
}

/// SNMPv1 PDU variants allowed inside an RFC 1157 `Message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmpV1Pdus {
    /// `GetRequest-PDU` (`0xA0`).
    GetRequest(SnmpV1Pdu),
    /// `GetNextRequest-PDU` (`0xA1`).
    GetNextRequest(SnmpV1Pdu),
    /// `GetResponse-PDU` (`0xA2`).
    GetResponse(SnmpV1Pdu),
    /// `SetRequest-PDU` (`0xA3`).
    SetRequest(SnmpV1Pdu),
    /// `Trap-PDU` (`0xA4`).
    Trap(SnmpV1TrapPdu),
}

/// Decoded or encodable RFC 1157 SNMPv1 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmpV1Message {
    /// Protocol version integer (`0` for SNMPv1).
    pub version: i64,
    /// Cleartext community octet string.
    pub community: Vec<u8>,
    /// Encapsulated SNMPv1 PDU.
    pub data: SnmpV1Pdus,
}

/// SMIv2 object syntax value types (RFC 2578).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmiV2Value {
    /// Signed integer (`INTEGER`, `0x02`).
    Integer(i64),
    /// Byte string (`OCTET STRING`, `0x04`).
    OctetString(Vec<u8>),
    /// Object identifier (`OBJECT IDENTIFIER`, `0x06`).
    ObjectId(Oid),
    /// IPv4 address (`IpAddress`, `[APPLICATION 0]`, `0x40`, exact length 4).
    IpAddress([u8; 4]),
    /// 32-bit wrapping counter (`Counter32`, `[APPLICATION 1]`, `0x41`).
    Counter32(u32),
    /// 32-bit non-wrapping gauge (`Gauge32` / `Unsigned32`, `[APPLICATION 2]`, `0x42`).
    Gauge32(u32),
    /// 32-bit hundredths-of-a-second uptime (`TimeTicks`, `[APPLICATION 3]`, `0x43`).
    TimeTicks(u32),
    /// Arbitrary wrapped bytes (`Opaque`, `[APPLICATION 4]`, `0x44`).
    Opaque(Vec<u8>),
    /// 64-bit wrapping counter (`Counter64`, `[APPLICATION 6]`, `0x46`).
    Counter64(u64),
}

/// SNMPv2/v3 variable binding value including RFC 3416 exception tags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmpV2VarBindValue {
    /// Unspecified value (`NULL`, `0x05`).
    Unspecified,
    /// Exception `noSuchObject` (`[0] IMPLICIT NULL`, `0x80`).
    NoSuchObject,
    /// Exception `noSuchInstance` (`[1] IMPLICIT NULL`, `0x81`).
    NoSuchInstance,
    /// Exception `endOfMibView` (`[2] IMPLICIT NULL`, `0x82`).
    EndOfMibView,
    /// Concrete SMIv2 value.
    Value(SmiV2Value),
}

/// Single SNMPv2/v3 variable binding (`VarBind`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmpV2VarBind {
    /// Variable object identifier.
    pub name: Oid,
    /// Variable SMIv2 value or exception marker.
    pub value: SnmpV2VarBindValue,
}

/// Standard SNMPv2/v3 PDU body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmpV2Pdu {
    /// 32-bit signed request correlation identifier.
    pub request_id: i32,
    /// Error status code.
    pub error_status: i64,
    /// 1-based failing variable index.
    pub error_index: i64,
    /// Ordered variable bindings.
    pub variable_bindings: Vec<SnmpV2VarBind>,
}

/// SNMPv2/v3 `GetBulkRequest-PDU` body (RFC 3416 §4.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmpV2BulkPdu {
    /// 32-bit signed request correlation identifier.
    pub request_id: i32,
    /// Number of non-repeating leading variables.
    pub non_repeaters: u32,
    /// Maximum repetitions for remaining variables.
    pub max_repetitions: u32,
    /// Ordered variable bindings.
    pub variable_bindings: Vec<SnmpV2VarBind>,
}

/// SNMPv2/v3 PDU variants (RFC 3416).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmpV2Pdus {
    /// `GetRequest-PDU` (`0xA0`).
    GetRequest(SnmpV2Pdu),
    /// `GetNextRequest-PDU` (`0xA1`).
    GetNextRequest(SnmpV2Pdu),
    /// `Response-PDU` (`0xA2`).
    Response(SnmpV2Pdu),
    /// `SetRequest-PDU` (`0xA3`).
    SetRequest(SnmpV2Pdu),
    /// `GetBulkRequest-PDU` (`0xA5`).
    GetBulkRequest(SnmpV2BulkPdu),
    /// `InformRequest-PDU` (`0xA6`).
    InformRequest(SnmpV2Pdu),
    /// `SNMPv2-Trap-PDU` (`0xA7`).
    Trap(SnmpV2Pdu),
    /// `Report-PDU` (`0xA8`).
    Report(SnmpV2Pdu),
}

/// Decoded or encodable RFC 1901 / RFC 3416 SNMPv2c message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnmpV2Message {
    /// Protocol version integer (`1` for SNMPv2c).
    pub version: i64,
    /// Cleartext community octet string.
    pub community: Vec<u8>,
    /// Encapsulated SNMPv2 PDU.
    pub data: SnmpV2Pdus,
}

/// SNMPv3 `HeaderData` sequence (RFC 3412 §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snmp3HeaderData {
    /// Message correlation identifier (`msgID`).
    pub message_id: i64,
    /// Maximum sender message size (`msgMaxSize`).
    pub max_size: i64,
    /// Security and reportable bit flags (`msgFlags`: bit 0 auth, bit 1 priv, bit 2 reportable).
    pub flags: u8,
    /// Security model identifier (`msgSecurityModel`, `3` for USM).
    pub security_model: i64,
}

/// SNMPv3 `UsmSecurityParameters` sequence (RFC 3414 §2.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsmSecurityParameters {
    /// Authoritative SNMP engine identifier bytes.
    pub authoritative_engine_id: Vec<u8>,
    /// Authoritative engine boot counter.
    pub authoritative_engine_boots: i64,
    /// Authoritative engine clock in seconds.
    pub authoritative_engine_time: i64,
    /// USM security name (`msgUserName`).
    pub user_name: Vec<u8>,
    /// Truncated HMAC authentication tag (`msgAuthenticationParameters`).
    pub authentication_parameters: Vec<u8>,
    /// Privacy salt / IV parameters (`msgPrivacyParameters`).
    pub privacy_parameters: Vec<u8>,
}

/// SNMPv3 plaintext `ScopedPDU` sequence (RFC 3412 §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedPdu {
    /// Context SNMP engine identifier bytes.
    pub context_engine_id: Vec<u8>,
    /// Context name bytes.
    pub context_name: Vec<u8>,
    /// Encapsulated SNMPv2/v3 PDU.
    pub data: SnmpV2Pdus,
}

/// SNMPv3 `ScopedPduData` choice (`plaintext` `SEQUENCE` or `encryptedPDU` `OCTET STRING`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopedPduData {
    /// Unencrypted `ScopedPDU` (`0x30`).
    Cleartext(ScopedPdu),
    /// Encrypted `ScopedPDU` ciphertext (`0x04`).
    Encrypted(Vec<u8>),
}

/// Decoded or encodable RFC 3412 SNMPv3 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snmp3Message {
    /// Protocol version integer (`3` for SNMPv3).
    pub version: i64,
    /// Message header metadata (`msgGlobalData`).
    pub global_data: Snmp3HeaderData,
    /// Encoded security model parameters (`msgSecurityParameters`).
    pub security_parameters: Vec<u8>,
    /// Plaintext or encrypted `ScopedPduData` (`msgData`).
    pub scoped_data: ScopedPduData,
}

/// Parses a single definite-length ASN.1 BER TLV header at `pos`, returning
/// `(tag, value_start, value_end)`.
///
/// Rejects indefinite length (`0x80`), reserved length (`0xFF`), length-of-length `> 4`,
/// arithmetic overflow, and truncated headers or values.
pub fn parse_tlv_header(buf: &[u8], pos: usize) -> Result<(u8, usize, usize), BerError> {
    let tag = *buf.get(pos).ok_or(BerError::Truncated)?;
    let len_pos = pos.checked_add(1).ok_or(BerError::LengthOverflow)?;
    let len_byte = *buf.get(len_pos).ok_or(BerError::Truncated)?;

    let (val_start, val_len) = if (len_byte & 0x80) == 0 {
        let start = pos.checked_add(2).ok_or(BerError::LengthOverflow)?;
        (start, usize::from(len_byte))
    } else if len_byte == 0x80 {
        return Err(BerError::IndefiniteLength);
    } else if len_byte == 0xFF {
        return Err(BerError::ReservedLength);
    } else {
        let num_octets = usize::from(len_byte & 0x7F);
        if num_octets > 4 {
            return Err(BerError::LengthTooLong);
        }
        let start = pos.checked_add(2).ok_or(BerError::LengthOverflow)?;
        let end = start
            .checked_add(num_octets)
            .ok_or(BerError::LengthOverflow)?;
        let len_slice = buf.get(start..end).ok_or(BerError::Truncated)?;
        let mut len_u32 = 0u32;
        for &b in len_slice {
            len_u32 = (len_u32 << 8) | u32::from(b);
        }
        let len = usize::try_from(len_u32).map_err(|_| BerError::LengthOverflow)?;
        (end, len)
    };

    let val_end = val_start
        .checked_add(val_len)
        .ok_or(BerError::LengthOverflow)?;
    if val_end > buf.len() {
        return Err(BerError::Truncated);
    }
    Ok((tag, val_start, val_end))
}

/// Iteratively validates a single BER TLV tree starting at offset `0` against `initial_depth`,
/// [`MAX_BER_DEPTH`], and a shared `elements` budget capped at [`MAX_BER_ELEMENTS`].
///
/// Returns the byte offset immediately after the root TLV (`root_end`).
pub fn validate_tlv_tree(
    buf: &[u8],
    initial_depth: usize,
    elements: &mut usize,
) -> Result<usize, BerError> {
    if initial_depth > MAX_BER_DEPTH {
        return Err(BerError::MaxDepthExceeded);
    }
    let (root_tag, root_start, root_end) = parse_tlv_header(buf, 0)?;
    bump_elements(elements)?;

    if (root_tag & 0x20) == 0 {
        return Ok(root_end);
    }

    let child_depth = initial_depth
        .checked_add(1)
        .ok_or(BerError::MaxDepthExceeded)?;
    if child_depth > MAX_BER_DEPTH {
        return Err(BerError::MaxDepthExceeded);
    }

    let mut stack: Vec<(usize, usize, usize)> = vec![(root_start, root_end, child_depth)];
    while let Some((pos, end, depth)) = stack.pop() {
        if pos == end {
            continue;
        }
        if depth > MAX_BER_DEPTH {
            return Err(BerError::MaxDepthExceeded);
        }
        let slice = buf.get(..end).ok_or(BerError::Truncated)?;
        let (tag, val_start, val_end) = parse_tlv_header(slice, pos)?;
        bump_elements(elements)?;

        if val_end < end {
            stack.push((val_end, end, depth));
        }
        if (tag & 0x20) != 0 {
            let next_depth = depth.checked_add(1).ok_or(BerError::MaxDepthExceeded)?;
            if next_depth > MAX_BER_DEPTH {
                return Err(BerError::MaxDepthExceeded);
            }
            stack.push((val_start, val_end, next_depth));
        }
    }

    Ok(root_end)
}

/// Increments the shared TLV element counter and enforces [`MAX_BER_ELEMENTS`].
fn bump_elements(elements: &mut usize) -> Result<(), BerError> {
    let next = elements
        .checked_add(1)
        .ok_or(BerError::MaxElementsExceeded)?;
    if next > MAX_BER_ELEMENTS {
        return Err(BerError::MaxElementsExceeded);
    }
    *elements = next;
    Ok(())
}

/// Encodes a minimal definite BER length into `out` (supporting lengths up to `u32::MAX`).
pub fn encode_length(out: &mut Vec<u8>, len: usize) -> Result<(), BerError> {
    let len_u32 = u32::try_from(len).map_err(|_| BerError::LengthOverflow)?;
    if len_u32 < 0x80 {
        out.push(len_u32 as u8);
    } else if len_u32 <= 0xFF {
        out.push(0x81);
        out.push(len_u32 as u8);
    } else if len_u32 <= 0xFFFF {
        let be = len_u32.to_be_bytes();
        out.push(0x82);
        out.extend_from_slice(&be[2..4]);
    } else if len_u32 <= 0x00FF_FFFF {
        let be = len_u32.to_be_bytes();
        out.push(0x83);
        out.extend_from_slice(&be[1..4]);
    } else {
        out.push(0x84);
        out.extend_from_slice(&len_u32.to_be_bytes());
    }
    Ok(())
}

/// Encodes a single BER TLV (`tag`, minimal definite length, raw `value`) into `out`.
pub fn encode_tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<(), BerError> {
    out.push(tag);
    encode_length(out, value.len())?;
    out.extend_from_slice(value);
    Ok(())
}

/// Encodes a signed `i64` as minimal two's-complement BER integer bytes in a stack array.
fn encode_i64_minimal(val: i64) -> ([u8; 8], usize) {
    let bytes = val.to_be_bytes();
    let mut start = 0usize;
    while start < 7 {
        let cur = bytes[start];
        let next_msb = bytes[start + 1] & 0x80;
        if (cur == 0x00 && next_msb == 0) || (cur == 0xFF && next_msb != 0) {
            start += 1;
        } else {
            break;
        }
    }
    (bytes, start)
}

/// Encodes an unsigned `u64` as minimal non-negative two's-complement BER integer bytes on the stack.
fn encode_u64_minimal(val: u64) -> ([u8; 9], usize) {
    let mut bytes = [0u8; 9];
    bytes[1..9].copy_from_slice(&val.to_be_bytes());
    let mut start = 0usize;
    while start < 8 && bytes[start] == 0x00 && (bytes[start + 1] & 0x80) == 0 {
        start += 1;
    }
    (bytes, start)
}

/// Encodes a signed `i64` BER TLV with the given `tag` into `out` without heap temporaries.
pub fn encode_integer_i64(out: &mut Vec<u8>, tag: u8, val: i64) -> Result<(), BerError> {
    let (bytes, start) = encode_i64_minimal(val);
    encode_tlv(out, tag, &bytes[start..])
}

/// Encodes an unsigned `u64` BER TLV with the given `tag` into `out` without heap temporaries.
pub fn encode_integer_u64(out: &mut Vec<u8>, tag: u8, val: u64) -> Result<(), BerError> {
    let (bytes, start) = encode_u64_minimal(val);
    encode_tlv(out, tag, &bytes[start..])
}

/// Encodes an octet string (or `IpAddress`/`Opaque`) BER TLV with the given `tag` into `out`.
pub fn encode_octet_string(out: &mut Vec<u8>, tag: u8, val: &[u8]) -> Result<(), BerError> {
    encode_tlv(out, tag, val)
}

/// Encodes an empty `NULL` or SMIv2 exception BER TLV (`tag`, `0x00`) into `out`.
pub fn encode_null(out: &mut Vec<u8>, tag: u8) -> Result<(), BerError> {
    encode_tlv(out, tag, &[])
}

/// Appends one base-128 VLQ OID subidentifier using a stack buffer.
fn push_vlq_u64(out: &mut Vec<u8>, mut sub: u64) {
    let mut tmp = [0u8; 10];
    let mut idx = 9usize;
    tmp[idx] = (sub & 0x7F) as u8;
    sub >>= 7;
    while sub > 0 {
        idx -= 1;
        tmp[idx] = ((sub & 0x7F) as u8) | 0x80;
        sub >>= 7;
    }
    out.extend_from_slice(&tmp[idx..]);
}

/// Encodes a validated [`Oid`] as a BER `OBJECT IDENTIFIER` (`0x06`) TLV into `out`.
pub fn encode_oid(out: &mut Vec<u8>, oid: &Oid) -> Result<(), BerError> {
    let arcs = oid.arcs();
    let Some(&first) = arcs.first() else {
        return Err(BerError::InvalidOid);
    };
    let Some(&second) = arcs.get(1) else {
        return Err(BerError::InvalidOid);
    };
    if first > 2 || (first < 2 && second >= 40) {
        return Err(BerError::InvalidOid);
    }
    let mut content = Vec::with_capacity(arcs.len().saturating_add(4));
    let combined = u64::from(first)
        .checked_mul(40)
        .and_then(|v| v.checked_add(u64::from(second)))
        .ok_or(BerError::InvalidOid)?;
    push_vlq_u64(&mut content, combined);
    for &arc in &arcs[2..] {
        push_vlq_u64(&mut content, u64::from(arc));
    }
    encode_tlv(out, TAG_OBJECT_IDENTIFIER, &content)
}

/// Decodes a minimal two's-complement BER integer slice into a signed `i64`.
pub fn decode_integer_i64(bytes: &[u8]) -> Result<i64, BerError> {
    let Some(&first) = bytes.first() else {
        return Err(BerError::InvalidInteger);
    };
    if bytes.len() >= 2 {
        let second_msb = bytes[1] & 0x80;
        if (first == 0x00 && second_msb == 0) || (first == 0xFF && second_msb != 0) {
            return Err(BerError::InvalidInteger);
        }
    }
    if bytes.len() > 8 {
        return Err(BerError::IntegerOverflow);
    }
    let fill = if (first & 0x80) != 0 { 0xFF } else { 0x00 };
    let mut buf = [fill; 8];
    let offset = 8 - bytes.len();
    buf[offset..].copy_from_slice(bytes);
    Ok(i64::from_be_bytes(buf))
}

/// Decodes a minimal non-negative two's-complement BER integer slice into an unsigned `u64`.
pub fn decode_integer_u64(bytes: &[u8]) -> Result<u64, BerError> {
    let Some(&first) = bytes.first() else {
        return Err(BerError::InvalidInteger);
    };
    if (first & 0x80) != 0 {
        return Err(BerError::InvalidInteger);
    }
    if bytes.len() >= 2 && first == 0x00 && (bytes[1] & 0x80) == 0 {
        return Err(BerError::InvalidInteger);
    }
    let payload = if first == 0x00 && bytes.len() > 1 {
        &bytes[1..]
    } else {
        bytes
    };
    if payload.len() > 8 {
        return Err(BerError::IntegerOverflow);
    }
    let mut buf = [0u8; 8];
    let offset = 8 - payload.len();
    buf[offset..].copy_from_slice(payload);
    Ok(u64::from_be_bytes(buf))
}

/// Decodes a minimal non-negative BER integer slice into an unsigned `u32`.
pub fn decode_integer_u32(bytes: &[u8]) -> Result<u32, BerError> {
    let val = decode_integer_u64(bytes)?;
    u32::try_from(val).map_err(|_| BerError::IntegerOverflow)
}

/// Decodes a minimal signed BER integer slice into a signed `i32`.
pub fn decode_integer_i32(bytes: &[u8]) -> Result<i32, BerError> {
    let val = decode_integer_i64(bytes)?;
    i32::try_from(val).map_err(|_| BerError::IntegerOverflow)
}

/// Decodes a BER `OBJECT IDENTIFIER` value slice into a validated [`Oid`].
///
/// Rejects empty encodings, overlong `0x80` VLQ prefixes, truncated continuation sequences,
/// integer overflows, and invalid root arc combinations.
pub fn decode_oid(bytes: &[u8]) -> Result<Oid, BerError> {
    if bytes.is_empty() {
        return Err(BerError::InvalidOid);
    }
    let mut pos = 0usize;
    let mut sub_idx = 0usize;
    let mut arcs = Vec::new();

    while pos < bytes.len() {
        let first_byte = bytes[pos];
        if first_byte == 0x80 {
            return Err(BerError::InvalidOid);
        }
        let mut acc = 0u64;
        let mut terminated = false;
        while pos < bytes.len() {
            let b = bytes[pos];
            pos += 1;
            acc = acc
                .checked_shl(7)
                .ok_or(BerError::InvalidOid)?
                .checked_add(u64::from(b & 0x7F))
                .ok_or(BerError::InvalidOid)?;
            if (b & 0x80) == 0 {
                terminated = true;
                break;
            }
        }
        if !terminated {
            return Err(BerError::InvalidOid);
        }
        if sub_idx == 0 {
            let (first_arc, second_arc) = if acc < 40 {
                (0u32, u32::try_from(acc).map_err(|_| BerError::InvalidOid)?)
            } else if acc < 80 {
                (
                    1u32,
                    u32::try_from(acc - 40).map_err(|_| BerError::InvalidOid)?,
                )
            } else {
                (
                    2u32,
                    u32::try_from(acc - 80).map_err(|_| BerError::InvalidOid)?,
                )
            };
            arcs.push(first_arc);
            arcs.push(second_arc);
        } else {
            if arcs.len() >= MAX_BER_ELEMENTS {
                return Err(BerError::MaxElementsExceeded);
            }
            arcs.push(u32::try_from(acc).map_err(|_| BerError::InvalidOid)?);
        }
        sub_idx += 1;
    }

    Oid::new(arcs)
}

/// Cursor over a bounded BER byte slice for sequential schema decoding.
struct SliceCursor<'a> {
    /// Underlying byte slice.
    buf: &'a [u8],
    /// Current read position within `buf`.
    pos: usize,
}

impl<'a> SliceCursor<'a> {
    /// Creates a new cursor positioned at byte `0` of `buf`.
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Returns `true` when all bytes in `buf` have been consumed.
    const fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// Reads the next TLV header and returns `(tag, value_bytes)`.
    fn next_tlv(&mut self) -> Result<(u8, &'a [u8]), BerError> {
        let (tag, val_start, val_end) = parse_tlv_header(self.buf, self.pos)?;
        let val = self
            .buf
            .get(val_start..val_end)
            .ok_or(BerError::Truncated)?;
        self.pos = val_end;
        Ok((tag, val))
    }

    /// Reads the next TLV and requires its tag to equal `expected`.
    fn expect_tag(&mut self, expected: u8) -> Result<&'a [u8], BerError> {
        let (tag, val) = self.next_tlv()?;
        if tag != expected {
            return Err(BerError::UnexpectedTag {
                expected,
                found: tag,
            });
        }
        Ok(val)
    }

    /// Rejects any unconsumed trailing bytes inside a constructed container.
    fn finish(self) -> Result<(), BerError> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(BerError::TrailingData)
        }
    }
}

/// Encodes an SMIv1 variable binding value into `out`.
fn encode_smi_v1_value(out: &mut Vec<u8>, value: &SmiV1Value) -> Result<(), BerError> {
    match value {
        SmiV1Value::Null => encode_null(out, TAG_NULL),
        SmiV1Value::Integer(v) => encode_integer_i64(out, TAG_INTEGER, *v),
        SmiV1Value::OctetString(b) => encode_octet_string(out, TAG_OCTET_STRING, b),
        SmiV1Value::ObjectId(oid) => encode_oid(out, oid),
        SmiV1Value::IpAddress(ip) => encode_octet_string(out, TAG_IP_ADDRESS, ip),
        SmiV1Value::Counter32(c) => encode_integer_u64(out, TAG_COUNTER32, u64::from(*c)),
        SmiV1Value::Gauge32(g) => encode_integer_u64(out, TAG_GAUGE32, u64::from(*g)),
        SmiV1Value::TimeTicks(t) => encode_integer_u64(out, TAG_TIMETICKS, u64::from(*t)),
        SmiV1Value::Opaque(b) => encode_octet_string(out, TAG_OPAQUE, b),
    }
}

/// Encodes an SNMPv2/v3 variable binding value (including exception tags) into `out`.
fn encode_v2_vb_value(out: &mut Vec<u8>, value: &SnmpV2VarBindValue) -> Result<(), BerError> {
    match value {
        SnmpV2VarBindValue::Unspecified => encode_null(out, TAG_NULL),
        SnmpV2VarBindValue::NoSuchObject => encode_null(out, TAG_NO_SUCH_OBJECT),
        SnmpV2VarBindValue::NoSuchInstance => encode_null(out, TAG_NO_SUCH_INSTANCE),
        SnmpV2VarBindValue::EndOfMibView => encode_null(out, TAG_END_OF_MIB_VIEW),
        SnmpV2VarBindValue::Value(v) => match v {
            SmiV2Value::Integer(n) => encode_integer_i64(out, TAG_INTEGER, *n),
            SmiV2Value::OctetString(b) => encode_octet_string(out, TAG_OCTET_STRING, b),
            SmiV2Value::ObjectId(oid) => encode_oid(out, oid),
            SmiV2Value::IpAddress(ip) => encode_octet_string(out, TAG_IP_ADDRESS, ip),
            SmiV2Value::Counter32(c) => encode_integer_u64(out, TAG_COUNTER32, u64::from(*c)),
            SmiV2Value::Gauge32(g) => encode_integer_u64(out, TAG_GAUGE32, u64::from(*g)),
            SmiV2Value::TimeTicks(t) => encode_integer_u64(out, TAG_TIMETICKS, u64::from(*t)),
            SmiV2Value::Opaque(b) => encode_octet_string(out, TAG_OPAQUE, b),
            SmiV2Value::Counter64(c) => encode_integer_u64(out, TAG_COUNTER64, *c),
        },
    }
}

/// Encodes a list of SNMPv1 variable bindings as a BER `SEQUENCE OF VarBind`.
fn encode_v1_varbind_list(out: &mut Vec<u8>, vbs: &[SnmpV1VarBind]) -> Result<(), BerError> {
    let mut list_buf = Vec::new();
    for vb in vbs {
        let mut vb_buf = Vec::new();
        encode_oid(&mut vb_buf, &vb.name)?;
        encode_smi_v1_value(&mut vb_buf, &vb.value)?;
        encode_tlv(&mut list_buf, TAG_SEQUENCE, &vb_buf)?;
    }
    encode_tlv(out, TAG_SEQUENCE, &list_buf)
}

/// Encodes a list of SNMPv2/v3 variable bindings as a BER `SEQUENCE OF VarBind`.
fn encode_v2_varbind_list(out: &mut Vec<u8>, vbs: &[SnmpV2VarBind]) -> Result<(), BerError> {
    let mut list_buf = Vec::new();
    for vb in vbs {
        let mut vb_buf = Vec::new();
        encode_oid(&mut vb_buf, &vb.name)?;
        encode_v2_vb_value(&mut vb_buf, &vb.value)?;
        encode_tlv(&mut list_buf, TAG_SEQUENCE, &vb_buf)?;
    }
    encode_tlv(out, TAG_SEQUENCE, &list_buf)
}

/// Encodes an SNMPv1 standard PDU (`GetRequest`, `GetNextRequest`, `GetResponse`, `SetRequest`).
fn encode_v1_pdu(out: &mut Vec<u8>, tag: u8, pdu: &SnmpV1Pdu) -> Result<(), BerError> {
    let mut body = Vec::new();
    encode_integer_i64(&mut body, TAG_INTEGER, pdu.request_id)?;
    encode_integer_i64(&mut body, TAG_INTEGER, pdu.error_status)?;
    encode_integer_i64(&mut body, TAG_INTEGER, pdu.error_index)?;
    encode_v1_varbind_list(&mut body, &pdu.variable_bindings)?;
    encode_tlv(out, tag, &body)
}

/// Encodes an SNMPv2/v3 standard PDU or `GetBulkRequest-PDU`.
fn encode_v2_pdus(out: &mut Vec<u8>, pdus: &SnmpV2Pdus) -> Result<(), BerError> {
    match pdus {
        SnmpV2Pdus::GetBulkRequest(bulk) => {
            let mut body = Vec::new();
            encode_integer_i64(&mut body, TAG_INTEGER, i64::from(bulk.request_id))?;
            encode_integer_i64(&mut body, TAG_INTEGER, i64::from(bulk.non_repeaters))?;
            encode_integer_i64(&mut body, TAG_INTEGER, i64::from(bulk.max_repetitions))?;
            encode_v2_varbind_list(&mut body, &bulk.variable_bindings)?;
            encode_tlv(out, TAG_GET_BULK_REQUEST, &body)
        }
        SnmpV2Pdus::GetRequest(p) => encode_v2_std_pdu(out, TAG_GET_REQUEST, p),
        SnmpV2Pdus::GetNextRequest(p) => encode_v2_std_pdu(out, TAG_GET_NEXT_REQUEST, p),
        SnmpV2Pdus::Response(p) => encode_v2_std_pdu(out, TAG_RESPONSE, p),
        SnmpV2Pdus::SetRequest(p) => encode_v2_std_pdu(out, TAG_SET_REQUEST, p),
        SnmpV2Pdus::InformRequest(p) => encode_v2_std_pdu(out, TAG_INFORM_REQUEST, p),
        SnmpV2Pdus::Trap(p) => encode_v2_std_pdu(out, TAG_V2_TRAP, p),
        SnmpV2Pdus::Report(p) => encode_v2_std_pdu(out, TAG_REPORT, p),
    }
}

/// Encodes a standard SNMPv2/v3 PDU carrying `(request_id, error_status, error_index, varbinds)`.
fn encode_v2_std_pdu(out: &mut Vec<u8>, tag: u8, pdu: &SnmpV2Pdu) -> Result<(), BerError> {
    let mut body = Vec::new();
    encode_integer_i64(&mut body, TAG_INTEGER, i64::from(pdu.request_id))?;
    encode_integer_i64(&mut body, TAG_INTEGER, pdu.error_status)?;
    encode_integer_i64(&mut body, TAG_INTEGER, pdu.error_index)?;
    encode_v2_varbind_list(&mut body, &pdu.variable_bindings)?;
    encode_tlv(out, tag, &body)
}

/// Encodes an RFC 1157 [`SnmpV1Message`] into BER bytes.
pub fn encode_snmp1_message(msg: &SnmpV1Message) -> Result<Vec<u8>, BerError> {
    let mut body = Vec::new();
    encode_integer_i64(&mut body, TAG_INTEGER, msg.version)?;
    encode_octet_string(&mut body, TAG_OCTET_STRING, &msg.community)?;
    match &msg.data {
        SnmpV1Pdus::GetRequest(p) => encode_v1_pdu(&mut body, TAG_GET_REQUEST, p)?,
        SnmpV1Pdus::GetNextRequest(p) => encode_v1_pdu(&mut body, TAG_GET_NEXT_REQUEST, p)?,
        SnmpV1Pdus::GetResponse(p) => encode_v1_pdu(&mut body, TAG_RESPONSE, p)?,
        SnmpV1Pdus::SetRequest(p) => encode_v1_pdu(&mut body, TAG_SET_REQUEST, p)?,
        SnmpV1Pdus::Trap(trap) => {
            let mut trap_body = Vec::new();
            encode_oid(&mut trap_body, &trap.enterprise)?;
            encode_octet_string(&mut trap_body, TAG_IP_ADDRESS, &trap.agent_addr)?;
            encode_integer_i64(&mut trap_body, TAG_INTEGER, trap.generic_trap)?;
            encode_integer_i64(&mut trap_body, TAG_INTEGER, trap.specific_trap)?;
            encode_integer_u64(&mut trap_body, TAG_TIMETICKS, u64::from(trap.time_stamp))?;
            encode_v1_varbind_list(&mut trap_body, &trap.variable_bindings)?;
            encode_tlv(&mut body, TAG_V1_TRAP, &trap_body)?;
        }
    }
    let mut out = Vec::with_capacity(body.len().saturating_add(5));
    encode_tlv(&mut out, TAG_SEQUENCE, &body)?;
    Ok(out)
}

/// Encodes an RFC 1901 / RFC 3416 [`SnmpV2Message`] into BER bytes.
pub fn encode_snmp2_message(msg: &SnmpV2Message) -> Result<Vec<u8>, BerError> {
    let mut body = Vec::new();
    encode_integer_i64(&mut body, TAG_INTEGER, msg.version)?;
    encode_octet_string(&mut body, TAG_OCTET_STRING, &msg.community)?;
    encode_v2_pdus(&mut body, &msg.data)?;
    let mut out = Vec::with_capacity(body.len().saturating_add(5));
    encode_tlv(&mut out, TAG_SEQUENCE, &body)?;
    Ok(out)
}

/// Encodes SNMPv3 [`UsmSecurityParameters`] into BER bytes.
pub fn encode_usm_security_parameters(usm: &UsmSecurityParameters) -> Result<Vec<u8>, BerError> {
    let mut body = Vec::new();
    encode_octet_string(&mut body, TAG_OCTET_STRING, &usm.authoritative_engine_id)?;
    encode_integer_i64(&mut body, TAG_INTEGER, usm.authoritative_engine_boots)?;
    encode_integer_i64(&mut body, TAG_INTEGER, usm.authoritative_engine_time)?;
    encode_octet_string(&mut body, TAG_OCTET_STRING, &usm.user_name)?;
    encode_octet_string(&mut body, TAG_OCTET_STRING, &usm.authentication_parameters)?;
    encode_octet_string(&mut body, TAG_OCTET_STRING, &usm.privacy_parameters)?;
    let mut out = Vec::with_capacity(body.len().saturating_add(5));
    encode_tlv(&mut out, TAG_SEQUENCE, &body)?;
    Ok(out)
}

/// Encodes an SNMPv3 plaintext [`ScopedPdu`] into BER bytes.
pub fn encode_scoped_pdu(scoped: &ScopedPdu) -> Result<Vec<u8>, BerError> {
    let mut body = Vec::new();
    encode_octet_string(&mut body, TAG_OCTET_STRING, &scoped.context_engine_id)?;
    encode_octet_string(&mut body, TAG_OCTET_STRING, &scoped.context_name)?;
    encode_v2_pdus(&mut body, &scoped.data)?;
    let mut out = Vec::with_capacity(body.len().saturating_add(5));
    encode_tlv(&mut out, TAG_SEQUENCE, &body)?;
    Ok(out)
}

/// Encodes an RFC 3412 [`Snmp3Message`] into BER bytes, rejecting `priv`-without-`auth`.
pub fn encode_snmp3_message(msg: &Snmp3Message) -> Result<Vec<u8>, BerError> {
    if (msg.global_data.flags & 0x02) != 0 && (msg.global_data.flags & 0x01) == 0 {
        return Err(BerError::InvalidMsgFlags);
    }
    let mut header = Vec::new();
    encode_integer_i64(&mut header, TAG_INTEGER, msg.global_data.message_id)?;
    encode_integer_i64(&mut header, TAG_INTEGER, msg.global_data.max_size)?;
    encode_octet_string(&mut header, TAG_OCTET_STRING, &[msg.global_data.flags])?;
    encode_integer_i64(&mut header, TAG_INTEGER, msg.global_data.security_model)?;

    let mut body = Vec::new();
    encode_integer_i64(&mut body, TAG_INTEGER, msg.version)?;
    encode_tlv(&mut body, TAG_SEQUENCE, &header)?;
    encode_octet_string(&mut body, TAG_OCTET_STRING, &msg.security_parameters)?;
    match &msg.scoped_data {
        ScopedPduData::Cleartext(scoped) => {
            if (msg.global_data.flags & 0x02) != 0 {
                return Err(BerError::InvalidMsgFlags);
            }
            let bytes = encode_scoped_pdu(scoped)?;
            body.extend_from_slice(&bytes);
        }
        ScopedPduData::Encrypted(ciphertext) => {
            if (msg.global_data.flags & 0x02) == 0 {
                return Err(BerError::InvalidMsgFlags);
            }
            encode_octet_string(&mut body, TAG_OCTET_STRING, ciphertext)?;
        }
    }

    let mut out = Vec::with_capacity(body.len().saturating_add(5));
    encode_tlv(&mut out, TAG_SEQUENCE, &body)?;
    Ok(out)
}

/// Converts a 4-byte BER slice into an IPv4 array, rejecting any length `!= 4`.
fn decode_ipv4_exact(bytes: &[u8]) -> Result<[u8; 4], BerError> {
    bytes
        .try_into()
        .map_err(|_| BerError::InvalidIpAddressLength(bytes.len()))
}

/// Decodes a `NULL` or SMIv2 exception slice, requiring zero length.
fn require_empty(bytes: &[u8]) -> Result<(), BerError> {
    if bytes.is_empty() {
        Ok(())
    } else {
        Err(BerError::InvalidNullLength)
    }
}

/// Decodes a single SMIv1 variable binding value from `(tag, bytes)`.
fn decode_smi_v1_value(tag: u8, bytes: &[u8]) -> Result<SmiV1Value, BerError> {
    match tag {
        TAG_NULL => {
            require_empty(bytes)?;
            Ok(SmiV1Value::Null)
        }
        TAG_INTEGER => Ok(SmiV1Value::Integer(decode_integer_i64(bytes)?)),
        TAG_OCTET_STRING => Ok(SmiV1Value::OctetString(bytes.to_vec())),
        TAG_OBJECT_IDENTIFIER => Ok(SmiV1Value::ObjectId(decode_oid(bytes)?)),
        TAG_IP_ADDRESS => Ok(SmiV1Value::IpAddress(decode_ipv4_exact(bytes)?)),
        TAG_COUNTER32 => Ok(SmiV1Value::Counter32(decode_integer_u32(bytes)?)),
        TAG_GAUGE32 => Ok(SmiV1Value::Gauge32(decode_integer_u32(bytes)?)),
        TAG_TIMETICKS => Ok(SmiV1Value::TimeTicks(decode_integer_u32(bytes)?)),
        TAG_OPAQUE => Ok(SmiV1Value::Opaque(bytes.to_vec())),
        other => Err(BerError::InvalidPduTag(other)),
    }
}

/// Decodes an SNMPv2/v3 variable binding value (including exception tags) from `(tag, bytes)`.
fn decode_v2_vb_value(tag: u8, bytes: &[u8]) -> Result<SnmpV2VarBindValue, BerError> {
    match tag {
        TAG_NULL => {
            require_empty(bytes)?;
            Ok(SnmpV2VarBindValue::Unspecified)
        }
        TAG_NO_SUCH_OBJECT => {
            require_empty(bytes)?;
            Ok(SnmpV2VarBindValue::NoSuchObject)
        }
        TAG_NO_SUCH_INSTANCE => {
            require_empty(bytes)?;
            Ok(SnmpV2VarBindValue::NoSuchInstance)
        }
        TAG_END_OF_MIB_VIEW => {
            require_empty(bytes)?;
            Ok(SnmpV2VarBindValue::EndOfMibView)
        }
        TAG_INTEGER => Ok(SnmpV2VarBindValue::Value(SmiV2Value::Integer(
            decode_integer_i64(bytes)?,
        ))),
        TAG_OCTET_STRING => Ok(SnmpV2VarBindValue::Value(SmiV2Value::OctetString(
            bytes.to_vec(),
        ))),
        TAG_OBJECT_IDENTIFIER => Ok(SnmpV2VarBindValue::Value(SmiV2Value::ObjectId(decode_oid(
            bytes,
        )?))),
        TAG_IP_ADDRESS => Ok(SnmpV2VarBindValue::Value(SmiV2Value::IpAddress(
            decode_ipv4_exact(bytes)?,
        ))),
        TAG_COUNTER32 => Ok(SnmpV2VarBindValue::Value(SmiV2Value::Counter32(
            decode_integer_u32(bytes)?,
        ))),
        TAG_GAUGE32 => Ok(SnmpV2VarBindValue::Value(SmiV2Value::Gauge32(
            decode_integer_u32(bytes)?,
        ))),
        TAG_TIMETICKS => Ok(SnmpV2VarBindValue::Value(SmiV2Value::TimeTicks(
            decode_integer_u32(bytes)?,
        ))),
        TAG_OPAQUE => Ok(SnmpV2VarBindValue::Value(SmiV2Value::Opaque(
            bytes.to_vec(),
        ))),
        TAG_COUNTER64 => Ok(SnmpV2VarBindValue::Value(SmiV2Value::Counter64(
            decode_integer_u64(bytes)?,
        ))),
        other => Err(BerError::InvalidPduTag(other)),
    }
}

/// Decodes a `SEQUENCE OF VarBind` into SNMPv1 variable bindings.
fn decode_v1_varbind_list(bytes: &[u8]) -> Result<Vec<SnmpV1VarBind>, BerError> {
    let mut cur = SliceCursor::new(bytes);
    let mut out = Vec::new();
    while !cur.is_empty() {
        let vb_bytes = cur.expect_tag(TAG_SEQUENCE)?;
        let mut vb_cur = SliceCursor::new(vb_bytes);
        let name = decode_oid(vb_cur.expect_tag(TAG_OBJECT_IDENTIFIER)?)?;
        let (val_tag, val_bytes) = vb_cur.next_tlv()?;
        let value = decode_smi_v1_value(val_tag, val_bytes)?;
        vb_cur.finish()?;
        out.push(SnmpV1VarBind { name, value });
    }
    Ok(out)
}

/// Decodes a `SEQUENCE OF VarBind` into SNMPv2/v3 variable bindings.
fn decode_v2_varbind_list(bytes: &[u8]) -> Result<Vec<SnmpV2VarBind>, BerError> {
    let mut cur = SliceCursor::new(bytes);
    let mut out = Vec::new();
    while !cur.is_empty() {
        let vb_bytes = cur.expect_tag(TAG_SEQUENCE)?;
        let mut vb_cur = SliceCursor::new(vb_bytes);
        let name = decode_oid(vb_cur.expect_tag(TAG_OBJECT_IDENTIFIER)?)?;
        let (val_tag, val_bytes) = vb_cur.next_tlv()?;
        let value = decode_v2_vb_value(val_tag, val_bytes)?;
        vb_cur.finish()?;
        out.push(SnmpV2VarBind { name, value });
    }
    Ok(out)
}

/// Decodes an SNMPv1 standard PDU body.
fn decode_v1_pdu(bytes: &[u8]) -> Result<SnmpV1Pdu, BerError> {
    let mut cur = SliceCursor::new(bytes);
    let request_id = decode_integer_i64(cur.expect_tag(TAG_INTEGER)?)?;
    let error_status = decode_integer_i64(cur.expect_tag(TAG_INTEGER)?)?;
    let error_index = decode_integer_i64(cur.expect_tag(TAG_INTEGER)?)?;
    let variable_bindings = decode_v1_varbind_list(cur.expect_tag(TAG_SEQUENCE)?)?;
    cur.finish()?;
    Ok(SnmpV1Pdu {
        request_id,
        error_status,
        error_index,
        variable_bindings,
    })
}

/// Decodes an SNMPv2/v3 standard PDU body.
fn decode_v2_std_pdu(bytes: &[u8]) -> Result<SnmpV2Pdu, BerError> {
    let mut cur = SliceCursor::new(bytes);
    let request_id = decode_integer_i32(cur.expect_tag(TAG_INTEGER)?)?;
    let error_status = decode_integer_i64(cur.expect_tag(TAG_INTEGER)?)?;
    let error_index = decode_integer_i64(cur.expect_tag(TAG_INTEGER)?)?;
    let variable_bindings = decode_v2_varbind_list(cur.expect_tag(TAG_SEQUENCE)?)?;
    cur.finish()?;
    Ok(SnmpV2Pdu {
        request_id,
        error_status,
        error_index,
        variable_bindings,
    })
}

/// Decodes an SNMPv2/v3 PDU from `(tag, bytes)`.
fn decode_v2_pdus(tag: u8, bytes: &[u8]) -> Result<SnmpV2Pdus, BerError> {
    match tag {
        TAG_GET_REQUEST => Ok(SnmpV2Pdus::GetRequest(decode_v2_std_pdu(bytes)?)),
        TAG_GET_NEXT_REQUEST => Ok(SnmpV2Pdus::GetNextRequest(decode_v2_std_pdu(bytes)?)),
        TAG_RESPONSE => Ok(SnmpV2Pdus::Response(decode_v2_std_pdu(bytes)?)),
        TAG_SET_REQUEST => Ok(SnmpV2Pdus::SetRequest(decode_v2_std_pdu(bytes)?)),
        TAG_GET_BULK_REQUEST => {
            let mut cur = SliceCursor::new(bytes);
            let request_id = decode_integer_i32(cur.expect_tag(TAG_INTEGER)?)?;
            let non_repeaters = decode_integer_u32(cur.expect_tag(TAG_INTEGER)?)?;
            let max_repetitions = decode_integer_u32(cur.expect_tag(TAG_INTEGER)?)?;
            let variable_bindings = decode_v2_varbind_list(cur.expect_tag(TAG_SEQUENCE)?)?;
            cur.finish()?;
            Ok(SnmpV2Pdus::GetBulkRequest(SnmpV2BulkPdu {
                request_id,
                non_repeaters,
                max_repetitions,
                variable_bindings,
            }))
        }
        TAG_INFORM_REQUEST => Ok(SnmpV2Pdus::InformRequest(decode_v2_std_pdu(bytes)?)),
        TAG_V2_TRAP => Ok(SnmpV2Pdus::Trap(decode_v2_std_pdu(bytes)?)),
        TAG_REPORT => Ok(SnmpV2Pdus::Report(decode_v2_std_pdu(bytes)?)),
        other => Err(BerError::InvalidPduTag(other)),
    }
}

/// Decodes an RFC 1157 SNMPv1 message, returning the message and any trailing slice.
pub fn decode_snmp1_message_with_remainder(
    payload: &[u8],
) -> Result<(SnmpV1Message, &[u8]), BerError> {
    let mut elements = 0usize;
    let root_end = validate_tlv_tree(payload, 0, &mut elements)?;
    let (msg_bytes, rem) = payload.split_at(root_end);
    let mut root = SliceCursor::new(msg_bytes);
    let seq_bytes = root.expect_tag(TAG_SEQUENCE)?;
    root.finish()?;

    let mut cur = SliceCursor::new(seq_bytes);
    let version = decode_integer_i64(cur.expect_tag(TAG_INTEGER)?)?;
    let community = cur.expect_tag(TAG_OCTET_STRING)?.to_vec();
    let (pdu_tag, pdu_bytes) = cur.next_tlv()?;
    let data = match pdu_tag {
        TAG_GET_REQUEST => SnmpV1Pdus::GetRequest(decode_v1_pdu(pdu_bytes)?),
        TAG_GET_NEXT_REQUEST => SnmpV1Pdus::GetNextRequest(decode_v1_pdu(pdu_bytes)?),
        TAG_RESPONSE => SnmpV1Pdus::GetResponse(decode_v1_pdu(pdu_bytes)?),
        TAG_SET_REQUEST => SnmpV1Pdus::SetRequest(decode_v1_pdu(pdu_bytes)?),
        TAG_V1_TRAP => {
            let mut trap_cur = SliceCursor::new(pdu_bytes);
            let enterprise = decode_oid(trap_cur.expect_tag(TAG_OBJECT_IDENTIFIER)?)?;
            let agent_addr = decode_ipv4_exact(trap_cur.expect_tag(TAG_IP_ADDRESS)?)?;
            let generic_trap = decode_integer_i64(trap_cur.expect_tag(TAG_INTEGER)?)?;
            let specific_trap = decode_integer_i64(trap_cur.expect_tag(TAG_INTEGER)?)?;
            let time_stamp = decode_integer_u32(trap_cur.expect_tag(TAG_TIMETICKS)?)?;
            let variable_bindings = decode_v1_varbind_list(trap_cur.expect_tag(TAG_SEQUENCE)?)?;
            trap_cur.finish()?;
            SnmpV1Pdus::Trap(SnmpV1TrapPdu {
                enterprise,
                agent_addr,
                generic_trap,
                specific_trap,
                time_stamp,
                variable_bindings,
            })
        }
        other => return Err(BerError::InvalidPduTag(other)),
    };
    cur.finish()?;

    Ok((
        SnmpV1Message {
            version,
            community,
            data,
        },
        rem,
    ))
}

/// Decodes an exact RFC 1157 SNMPv1 message, rejecting trailing bytes.
pub fn decode_snmp1_message(payload: &[u8]) -> Result<SnmpV1Message, BerError> {
    let (msg, rem) = decode_snmp1_message_with_remainder(payload)?;
    if !rem.is_empty() {
        return Err(BerError::TrailingData);
    }
    Ok(msg)
}

/// Decodes an RFC 1901 / RFC 3416 SNMPv2c message, returning the message and any trailing slice.
pub fn decode_snmp2_message_with_remainder(
    payload: &[u8],
) -> Result<(SnmpV2Message, &[u8]), BerError> {
    let mut elements = 0usize;
    let root_end = validate_tlv_tree(payload, 0, &mut elements)?;
    let (msg_bytes, rem) = payload.split_at(root_end);
    let mut root = SliceCursor::new(msg_bytes);
    let seq_bytes = root.expect_tag(TAG_SEQUENCE)?;
    root.finish()?;

    let mut cur = SliceCursor::new(seq_bytes);
    let version = decode_integer_i64(cur.expect_tag(TAG_INTEGER)?)?;
    let community = cur.expect_tag(TAG_OCTET_STRING)?.to_vec();
    let (pdu_tag, pdu_bytes) = cur.next_tlv()?;
    let data = decode_v2_pdus(pdu_tag, pdu_bytes)?;
    cur.finish()?;

    Ok((
        SnmpV2Message {
            version,
            community,
            data,
        },
        rem,
    ))
}

/// Decodes an exact RFC 1901 / RFC 3416 SNMPv2c message, rejecting trailing bytes.
pub fn decode_snmp2_message(payload: &[u8]) -> Result<SnmpV2Message, BerError> {
    let (msg, rem) = decode_snmp2_message_with_remainder(payload)?;
    if !rem.is_empty() {
        return Err(BerError::TrailingData);
    }
    Ok(msg)
}

/// Decodes SNMPv3 `UsmSecurityParameters` under a caller-supplied depth and element budget.
pub fn decode_usm_security_parameters_with_budget(
    bytes: &[u8],
    initial_depth: usize,
    elements: &mut usize,
) -> Result<UsmSecurityParameters, BerError> {
    let end = validate_tlv_tree(bytes, initial_depth, elements)?;
    if end != bytes.len() {
        return Err(BerError::TrailingData);
    }
    let mut root = SliceCursor::new(bytes);
    let seq_bytes = root.expect_tag(TAG_SEQUENCE)?;
    root.finish()?;

    let mut cur = SliceCursor::new(seq_bytes);
    let authoritative_engine_id = cur.expect_tag(TAG_OCTET_STRING)?.to_vec();
    let authoritative_engine_boots = decode_integer_i64(cur.expect_tag(TAG_INTEGER)?)?;
    let authoritative_engine_time = decode_integer_i64(cur.expect_tag(TAG_INTEGER)?)?;
    let user_name = cur.expect_tag(TAG_OCTET_STRING)?.to_vec();
    let authentication_parameters = cur.expect_tag(TAG_OCTET_STRING)?.to_vec();
    let privacy_parameters = cur.expect_tag(TAG_OCTET_STRING)?.to_vec();
    cur.finish()?;

    Ok(UsmSecurityParameters {
        authoritative_engine_id,
        authoritative_engine_boots,
        authoritative_engine_time,
        user_name,
        authentication_parameters,
        privacy_parameters,
    })
}

/// Decodes SNMPv3 `UsmSecurityParameters` with default root depth and element budget.
pub fn decode_usm_security_parameters(bytes: &[u8]) -> Result<UsmSecurityParameters, BerError> {
    let mut elements = 0usize;
    decode_usm_security_parameters_with_budget(bytes, 0, &mut elements)
}

/// Decodes an already-validated SNMPv3 `ScopedPDU` sequence body.
fn decode_scoped_pdu_body(seq_bytes: &[u8]) -> Result<ScopedPdu, BerError> {
    let mut cur = SliceCursor::new(seq_bytes);
    let context_engine_id = cur.expect_tag(TAG_OCTET_STRING)?.to_vec();
    let context_name = cur.expect_tag(TAG_OCTET_STRING)?.to_vec();
    let (pdu_tag, pdu_bytes) = cur.next_tlv()?;
    let data = decode_v2_pdus(pdu_tag, pdu_bytes)?;
    cur.finish()?;
    Ok(ScopedPdu {
        context_engine_id,
        context_name,
        data,
    })
}

/// Decodes a plaintext or decrypted SNMPv3 `ScopedPDU` under a caller-supplied depth and element
/// budget, returning the `ScopedPDU` and any trailing padding slice (e.g., DES-CBC zero padding).
pub fn decode_scoped_pdu_with_remainder_and_budget<'a>(
    bytes: &'a [u8],
    initial_depth: usize,
    elements: &mut usize,
) -> Result<(ScopedPdu, &'a [u8]), BerError> {
    let end = validate_tlv_tree(bytes, initial_depth, elements)?;
    let (scoped_bytes, rem) = bytes.split_at(end);
    let mut root = SliceCursor::new(scoped_bytes);
    let seq_bytes = root.expect_tag(TAG_SEQUENCE)?;
    root.finish()?;
    Ok((decode_scoped_pdu_body(seq_bytes)?, rem))
}

/// Decodes a plaintext or decrypted SNMPv3 `ScopedPDU` with trailing padding returned separately.
pub fn decode_scoped_pdu_with_remainder(bytes: &[u8]) -> Result<(ScopedPdu, &[u8]), BerError> {
    let mut elements = 0usize;
    decode_scoped_pdu_with_remainder_and_budget(bytes, 0, &mut elements)
}

/// Decodes an exact SNMPv3 `ScopedPDU` under a caller-supplied depth and element budget.
pub fn decode_scoped_pdu_with_budget(
    bytes: &[u8],
    initial_depth: usize,
    elements: &mut usize,
) -> Result<ScopedPdu, BerError> {
    let (scoped, rem) =
        decode_scoped_pdu_with_remainder_and_budget(bytes, initial_depth, elements)?;
    if !rem.is_empty() {
        return Err(BerError::TrailingData);
    }
    Ok(scoped)
}

/// Decodes an exact SNMPv3 `ScopedPDU`, rejecting trailing bytes.
pub fn decode_scoped_pdu(bytes: &[u8]) -> Result<ScopedPdu, BerError> {
    let mut elements = 0usize;
    decode_scoped_pdu_with_budget(bytes, 0, &mut elements)
}

/// Decodes an RFC 3412 SNMPv3 message, enforcing RFC 3412 `msgFlags` validation and bounded
/// iterative TLV validation across the outer message, inner USM parameters (when `securityModel == 3`),
/// and cleartext `ScopedPDU`.
pub fn decode_snmp3_message_with_remainder(
    payload: &[u8],
) -> Result<(Snmp3Message, &[u8]), BerError> {
    let mut elements = 0usize;
    let root_end = validate_tlv_tree(payload, 0, &mut elements)?;
    let (msg_bytes, rem) = payload.split_at(root_end);
    let mut root = SliceCursor::new(msg_bytes);
    let seq_bytes = root.expect_tag(TAG_SEQUENCE)?;
    root.finish()?;

    let mut cur = SliceCursor::new(seq_bytes);
    let version = decode_integer_i64(cur.expect_tag(TAG_INTEGER)?)?;

    let header_bytes = cur.expect_tag(TAG_SEQUENCE)?;
    let mut hcur = SliceCursor::new(header_bytes);
    let message_id = decode_integer_i64(hcur.expect_tag(TAG_INTEGER)?)?;
    let max_size = decode_integer_i64(hcur.expect_tag(TAG_INTEGER)?)?;
    let flags_bytes = hcur.expect_tag(TAG_OCTET_STRING)?;
    if flags_bytes.len() != 1 {
        return Err(BerError::InvalidMsgFlags);
    }
    let flags = flags_bytes[0];
    // RFC 3412 §6.2: privFlag (0x02) MUST NOT be set when authFlag (0x01) is unset.
    if (flags & 0x02) != 0 && (flags & 0x01) == 0 {
        return Err(BerError::InvalidMsgFlags);
    }
    let security_model = decode_integer_i64(hcur.expect_tag(TAG_INTEGER)?)?;
    hcur.finish()?;

    let security_parameters = cur.expect_tag(TAG_OCTET_STRING)?.to_vec();
    if security_model == 3 {
        let _ = decode_usm_security_parameters_with_budget(&security_parameters, 2, &mut elements)?;
    }

    let (scoped_tag, scoped_bytes) = cur.next_tlv()?;
    let scoped_data = match scoped_tag {
        TAG_SEQUENCE => {
            if (flags & 0x02) != 0 {
                return Err(BerError::InvalidMsgFlags);
            }
            ScopedPduData::Cleartext(decode_scoped_pdu_body(scoped_bytes)?)
        }
        TAG_OCTET_STRING => {
            if (flags & 0x02) == 0 {
                return Err(BerError::InvalidMsgFlags);
            }
            ScopedPduData::Encrypted(scoped_bytes.to_vec())
        }
        other => return Err(BerError::InvalidPduTag(other)),
    };
    cur.finish()?;

    Ok((
        Snmp3Message {
            version,
            global_data: Snmp3HeaderData {
                message_id,
                max_size,
                flags,
                security_model,
            },
            security_parameters,
            scoped_data,
        },
        rem,
    ))
}

/// Decodes an exact RFC 3412 SNMPv3 message, rejecting trailing bytes.
pub fn decode_snmp3_message(payload: &[u8]) -> Result<Snmp3Message, BerError> {
    let (msg, rem) = decode_snmp3_message_with_remainder(payload)?;
    if !rem.is_empty() {
        return Err(BerError::TrailingData);
    }
    Ok(msg)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "unit test assertions"
)]
mod tests {
    use super::*;

    /// Wraps `payload` in `depth` nested `0x30` SEQUENCE envelopes.
    fn build_nested_sequences(depth: usize, inner: &[u8]) -> Vec<u8> {
        let mut cur = inner.to_vec();
        for _ in 0..depth {
            let mut next = Vec::with_capacity(cur.len() + 5);
            encode_tlv(&mut next, TAG_SEQUENCE, &cur).unwrap();
            cur = next;
        }
        cur
    }

    /// Tests that a depth-1000 nested `0x30` bomb is rejected without stack overflow.
    #[test]
    fn rejects_depth_1000_sequence_bomb() {
        let bomb = build_nested_sequences(1000, &[TAG_NULL, 0x00]);
        assert_eq!(decode_snmp1_message(&bomb), Err(BerError::MaxDepthExceeded));
        assert_eq!(decode_snmp2_message(&bomb), Err(BerError::MaxDepthExceeded));
        assert_eq!(decode_snmp3_message(&bomb), Err(BerError::MaxDepthExceeded));
        assert_eq!(decode_scoped_pdu(&bomb), Err(BerError::MaxDepthExceeded));
        assert_eq!(
            decode_usm_security_parameters(&bomb),
            Err(BerError::MaxDepthExceeded)
        );
    }

    /// Tests that a depth-1000 `0x30` bomb hidden inside SNMPv3 `msgSecurityParameters` is rejected.
    #[test]
    fn rejects_nested_bomb_inside_usm_octet_string() {
        let bomb = build_nested_sequences(1000, &[TAG_NULL, 0x00]);
        let msg = Snmp3Message {
            version: 3,
            global_data: Snmp3HeaderData {
                message_id: 1,
                max_size: 65507,
                flags: 0x00,
                security_model: 3,
            },
            security_parameters: bomb,
            scoped_data: ScopedPduData::Cleartext(ScopedPdu {
                context_engine_id: vec![0x80, 0x00, 0x00, 0x00, 0x01],
                context_name: vec![],
                data: SnmpV2Pdus::GetRequest(SnmpV2Pdu {
                    request_id: 1,
                    error_status: 0,
                    error_index: 0,
                    variable_bindings: vec![],
                }),
            }),
        };
        let encoded = encode_snmp3_message(&msg).unwrap();
        assert_eq!(
            decode_snmp3_message(&encoded),
            Err(BerError::MaxDepthExceeded)
        );
    }

    /// Tests that exceeding `MAX_BER_ELEMENTS` fails cleanly.
    #[test]
    fn rejects_excess_element_count() {
        let mut inner = Vec::with_capacity((MAX_BER_ELEMENTS + 10) * 2);
        for _ in 0..(MAX_BER_ELEMENTS + 10) {
            inner.push(TAG_NULL);
            inner.push(0x00);
        }
        let mut bomb = Vec::new();
        encode_tlv(&mut bomb, TAG_SEQUENCE, &inner).unwrap();
        let mut budget = 0usize;
        assert_eq!(
            validate_tlv_tree(&bomb, 0, &mut budget),
            Err(BerError::MaxElementsExceeded)
        );
    }

    /// Tests rejection of indefinite (`0x80`), reserved (`0xFF`), and `>4`-octet lengths.
    #[test]
    fn rejects_invalid_length_encodings() {
        assert_eq!(
            parse_tlv_header(&[0x30, 0x80, 0x00, 0x00], 0),
            Err(BerError::IndefiniteLength)
        );
        assert_eq!(
            parse_tlv_header(&[0x30, 0xFF, 0x00], 0),
            Err(BerError::ReservedLength)
        );
        assert_eq!(
            parse_tlv_header(&[0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01], 0),
            Err(BerError::LengthTooLong)
        );
        assert_eq!(parse_tlv_header(&[0x30], 0), Err(BerError::Truncated));
        assert_eq!(
            parse_tlv_header(&[0x04, 0x05, 0x01, 0x02], 0),
            Err(BerError::Truncated)
        );
    }

    /// Tests OID VLQ overlong `0x80`, truncation, and invalid root arc rejection.
    #[test]
    fn rejects_invalid_oids_and_roundtrips_valid() {
        // Overlong 0x80 prefix on first and subsequent subidentifiers.
        assert_eq!(decode_oid(&[0x80, 0x2B]), Err(BerError::InvalidOid));
        assert_eq!(decode_oid(&[0x2B, 0x80, 0x01]), Err(BerError::InvalidOid));
        // Truncated continuation octet.
        assert_eq!(decode_oid(&[0x2B, 0x81]), Err(BerError::InvalidOid));
        // Empty OID.
        assert_eq!(decode_oid(&[]), Err(BerError::InvalidOid));
        // Invalid root arcs and single-arc OID.
        assert_eq!(Oid::new(vec![1]), Err(BerError::InvalidOid));
        assert_eq!(Oid::new(vec![3, 1]), Err(BerError::InvalidOid));
        assert_eq!(Oid::new(vec![0, 40]), Err(BerError::InvalidOid));
        assert_eq!(Oid::new(vec![1, 40]), Err(BerError::InvalidOid));
        assert_eq!(Oid::parse_str("1.40.1"), Err(BerError::InvalidOid));

        // Joint-iso-itu-t arc with second >= 40 and multi-byte VLQ arcs.
        let oid = Oid::parse_str(".2.999.3.128.16384").unwrap();
        let mut buf = Vec::new();
        encode_oid(&mut buf, &oid).unwrap();
        let (_, vs, ve) = parse_tlv_header(&buf, 0).unwrap();
        assert_eq!(decode_oid(&buf[vs..ve]).unwrap(), oid);
        assert_eq!(oid.to_dotted(), "2.999.3.128.16384");
    }

    /// Tests that SMI `IpAddress` rejects any length other than 4 octets.
    #[test]
    fn rejects_invalid_ip_address_lengths() {
        for bad_len in [0usize, 3, 5, 16] {
            let mut body = vec![TAG_IP_ADDRESS];
            encode_length(&mut body, bad_len).unwrap();
            body.extend(core::iter::repeat_n(0x01, bad_len));
            let (tag, vs, ve) = parse_tlv_header(&body, 0).unwrap();
            assert_eq!(
                decode_smi_v1_value(tag, &body[vs..ve]),
                Err(BerError::InvalidIpAddressLength(bad_len))
            );
            assert_eq!(
                decode_v2_vb_value(tag, &body[vs..ve]),
                Err(BerError::InvalidIpAddressLength(bad_len))
            );
        }
    }

    /// Tests that RFC 3412 `priv`-without-`auth` and wrong-length `msgFlags` are rejected.
    #[test]
    fn rejects_priv_without_auth_msg_flags() {
        for bad_flags in [0x02u8, 0x06u8] {
            let mut header = Vec::new();
            encode_integer_i64(&mut header, TAG_INTEGER, 1).unwrap();
            encode_integer_i64(&mut header, TAG_INTEGER, 65507).unwrap();
            encode_octet_string(&mut header, TAG_OCTET_STRING, &[bad_flags]).unwrap();
            encode_integer_i64(&mut header, TAG_INTEGER, 3).unwrap();

            let mut msg_body = Vec::new();
            encode_integer_i64(&mut msg_body, TAG_INTEGER, 3).unwrap();
            encode_tlv(&mut msg_body, TAG_SEQUENCE, &header).unwrap();
            encode_octet_string(&mut msg_body, TAG_OCTET_STRING, &[]).unwrap();
            encode_octet_string(&mut msg_body, TAG_OCTET_STRING, &[0xAA, 0xBB]).unwrap();

            let mut packet = Vec::new();
            encode_tlv(&mut packet, TAG_SEQUENCE, &msg_body).unwrap();
            assert_eq!(
                decode_snmp3_message(&packet),
                Err(BerError::InvalidMsgFlags)
            );
        }
    }

    /// Tests minimal two's-complement integer encoding/decoding boundaries and invalid forms.
    #[test]
    fn integer_boundaries_and_minimality() {
        for v in [
            i64::MIN,
            -2_147_483_648,
            -129,
            -128,
            -15,
            -1,
            0,
            1,
            127,
            128,
            2_147_483_647,
            i64::MAX,
        ] {
            let mut buf = Vec::new();
            encode_integer_i64(&mut buf, TAG_INTEGER, v).unwrap();
            let (_, vs, ve) = parse_tlv_header(&buf, 0).unwrap();
            assert_eq!(decode_integer_i64(&buf[vs..ve]).unwrap(), v);
        }
        for u in [0u64, 1, 127, 128, u64::from(u32::MAX), u64::MAX] {
            let mut buf = Vec::new();
            encode_integer_u64(&mut buf, TAG_COUNTER64, u).unwrap();
            let (_, vs, ve) = parse_tlv_header(&buf, 0).unwrap();
            assert_eq!(decode_integer_u64(&buf[vs..ve]).unwrap(), u);
        }
        assert_eq!(decode_integer_i64(&[]), Err(BerError::InvalidInteger));
        assert_eq!(
            decode_integer_i64(&[0x00, 0x01]),
            Err(BerError::InvalidInteger)
        );
        assert_eq!(
            decode_integer_i64(&[0xFF, 0xFF]),
            Err(BerError::InvalidInteger)
        );
        assert_eq!(decode_integer_u64(&[0x80]), Err(BerError::InvalidInteger));
    }

    /// Tests SMIv2 exception tags (`[0]`, `[1]`, `[2]`) and non-empty length rejection.
    #[test]
    fn smiv2_exception_tags_roundtrip() {
        let oid = Oid::parse_str("1.3.6.1.2.1.1.1.0").unwrap();
        let msg = SnmpV2Message {
            version: 1,
            community: b"public".to_vec(),
            data: SnmpV2Pdus::Response(SnmpV2Pdu {
                request_id: 7,
                error_status: 0,
                error_index: 0,
                variable_bindings: vec![
                    SnmpV2VarBind {
                        name: oid.clone(),
                        value: SnmpV2VarBindValue::NoSuchObject,
                    },
                    SnmpV2VarBind {
                        name: oid.clone(),
                        value: SnmpV2VarBindValue::NoSuchInstance,
                    },
                    SnmpV2VarBind {
                        name: oid,
                        value: SnmpV2VarBindValue::EndOfMibView,
                    },
                ],
            }),
        };
        let encoded = encode_snmp2_message(&msg).unwrap();
        assert_eq!(decode_snmp2_message(&encoded).unwrap(), msg);
        assert_eq!(
            decode_v2_vb_value(TAG_NO_SUCH_OBJECT, &[0x00]),
            Err(BerError::InvalidNullLength)
        );
        assert_eq!(
            decode_v2_vb_value(TAG_NO_SUCH_INSTANCE, &[0x00]),
            Err(BerError::InvalidNullLength)
        );
        assert_eq!(
            decode_v2_vb_value(TAG_END_OF_MIB_VIEW, &[0x00]),
            Err(BerError::InvalidNullLength)
        );
    }

    /// Tests `decode_scoped_pdu_with_remainder` cleanly splits DES-CBC trailing zero padding.
    #[test]
    fn scoped_pdu_remainder_ignores_des_zero_padding() {
        let scoped = ScopedPdu {
            context_engine_id: vec![0x80, 0x00, 0x00, 0x00, 0x01],
            context_name: b"ctx".to_vec(),
            data: SnmpV2Pdus::GetRequest(SnmpV2Pdu {
                request_id: 42,
                error_status: 0,
                error_index: 0,
                variable_bindings: vec![SnmpV2VarBind {
                    name: Oid::parse_str("1.3.6.1.2.1.1.1.0").unwrap(),
                    value: SnmpV2VarBindValue::Unspecified,
                }],
            }),
        };
        let mut padded = encode_scoped_pdu(&scoped).unwrap();
        padded.extend_from_slice(&[0x00, 0x00, 0x00]);
        let (decoded, rem) = decode_scoped_pdu_with_remainder(&padded).unwrap();
        assert_eq!(decoded, scoped);
        assert_eq!(rem, &[0x00, 0x00, 0x00]);
        assert_eq!(decode_scoped_pdu(&padded), Err(BerError::TrailingData));
    }
}
