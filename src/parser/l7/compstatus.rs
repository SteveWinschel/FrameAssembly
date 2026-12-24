//! RSerPool Component Status Protocol (`compstatus`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `compstatus` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `compstatus`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "senderid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "senderts",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "interval",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "location",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "workload",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "assoccount",
        kind: FieldKind::U16,
    },
];

/// Parses a `compstatus` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_compstatus_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Compstatus, "compstatus", FIELDS, input)
}
