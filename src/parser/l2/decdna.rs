//! DECnet Phase IV DNA Routing (`decdna`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `decdna` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `decdna`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "eco",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "usereco",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nodeid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "iinfo",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "blksize",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "priority",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "area",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hellotimer",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "routerhello",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "endnodehello",
        kind: FieldKind::Bool,
    },
];

/// Parses a `decdna` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_decdna_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Decdna, "decdna", FIELDS, input)
}
