//! Line Printer Daemon Protocol (LPD/LPR) (`lpd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lpd` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lpd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "queue",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "subcmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "count",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "filename",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "agent",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "jobnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ctrlhost",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ctrluser",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ctrltitle",
        kind: FieldKind::Str,
    },
];

/// Parses a `lpd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lpd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lpd, "lpd", FIELDS, input)
}
