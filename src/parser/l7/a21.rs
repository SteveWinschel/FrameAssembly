//! 3GPP2 A21 Signaling (`a21`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `a21` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `a21`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "airlink",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "a21ack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "eventnotif",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "corrid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "mnid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "cause",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "eventid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sectorid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "pilotpn",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "serviceopt",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ies",
        kind: FieldKind::Hex,
    },
];

/// Parses a `a21` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_a21_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::A21, "a21", FIELDS, input)
}
