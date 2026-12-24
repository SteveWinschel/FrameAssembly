//! ATSC 3.0 Low Level Signalling (`lls`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lls` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lls`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "slt",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "rrt",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "systime",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "aeat",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "onscreen",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "tableid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "groupid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "groupcount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tablever",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "xmlbody",
        kind: FieldKind::Str,
    },
];

/// Parses a `lls` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lls_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lls, "lls", FIELDS, input)
}
