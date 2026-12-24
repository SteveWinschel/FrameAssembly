//! ZeroC IceP (`icep`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `icep` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `icep`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "protomajor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "protominor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "encmajor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "encminor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "compression",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "idname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "operation",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "opmode",
        kind: FieldKind::U8,
    },
];

/// Parses a `icep` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_icep_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Icep, "icep", FIELDS, input)
}
