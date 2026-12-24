//! RTnet Real-Time MAC / TDMA (`rtmac`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rtmac` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rtmac`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "discipline",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tunnel",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "tdmaver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cycle",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "xmitstamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "schedxmit",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "rplcycle",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rplslot",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "reqstamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "rcvstamp",
        kind: FieldKind::U64,
    },
];

/// Parses a `rtmac` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rtmac_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rtmac, "rtmac", FIELDS, input)
}
