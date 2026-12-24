//! Apple Filing Protocol (AFP over DSI) (`afp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `afp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `afp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "afpcmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "afppad",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dsiflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dsicmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "erroff",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "volid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "did",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fork",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bitmap",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "reply",
        kind: FieldKind::Bool,
    },
];

/// Parses a `afp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_afp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Afp, "afp", FIELDS, input)
}
