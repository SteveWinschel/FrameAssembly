//! Sebek Kernel Data Capture Protocol v3 (`sebek`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sebek` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sebek`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sbkver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sbktype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "counter",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "timesec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "timeusec",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "parentpid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "pid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "uid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "fd",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "inode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "comm",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Str,
    },
];

/// Parses a `sebek` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sebek_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sebek, "sebek", FIELDS, input)
}
