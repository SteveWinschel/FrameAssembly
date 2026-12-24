//! SGs Application Part (`sgsap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `sgsap` and all 14 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `sgsap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "status",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pagingreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pagingrej",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "servreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "luareq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "resetind",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "resetack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "dlunitdata",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ulunitdata",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cause",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "imsi",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "mmename",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "vlrname",
        kind: FieldKind::Str,
    },
];

/// Parses a `sgsap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_sgsap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Sgsap, "sgsap", FIELDS, input)
}
