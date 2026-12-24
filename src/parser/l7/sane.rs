//! Scanner Access Now Easy (SANE Network) (`sane`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sane` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sane`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sanever",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "user",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "device",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "handle",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "option",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "action",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "resource",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
];

/// Parses a `sane` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sane_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sane, "sane", FIELDS, input)
}
