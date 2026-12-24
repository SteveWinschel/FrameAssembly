//! IEEE 802.11 Wireless LAN (via TZSP) (`wlan`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `wlan` and all 9 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `wlan`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "subtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "frametype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "duration",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "addr1",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "addr2",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "bssid",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "beaconint",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "capinfo",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ssid",
        kind: FieldKind::Str,
    },
];

/// Parses a `wlan` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_wlan_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Wlan, "wlan", FIELDS, input)
}
