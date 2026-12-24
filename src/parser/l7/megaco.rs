//! MEGACO / H.248 Text Encoding (`megaco`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `megaco` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `megaco`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "auditvalue",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "modify",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "add",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "subtract",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "servicechange",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "notify",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "reply",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ctx",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "termid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mode",
        kind: FieldKind::Str,
    },
];

/// Parses a `megaco` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_megaco_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Megaco, "megaco", FIELDS, input)
}
