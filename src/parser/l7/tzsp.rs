//! Tazmen Sniffer Protocol (TZSP) (`tzsp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tzsp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tzsp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "tzspver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tzsptype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "encap",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rssi",
        kind: FieldKind::I8,
    },
    FieldSpec {
        name: "snr",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rate",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "channel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fcsstatus",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sensormac",
        kind: FieldKind::Mac,
    },
    FieldSpec {
        name: "innerhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `tzsp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tzsp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tzsp, "tzsp", FIELDS, input)
}
