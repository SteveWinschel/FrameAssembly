//! Fibre Channel over IP (IANA 133) (`fcipproto`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `fcipproto` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `fcipproto`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rctl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "did",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "csctl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fctype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fctl",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "seqid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqcnt",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "oxid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rxid",
        kind: FieldKind::U16,
    },
];

/// Parses a `fcipproto` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_fcipproto_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Fcipproto, "fcipproto", FIELDS, input)
}
