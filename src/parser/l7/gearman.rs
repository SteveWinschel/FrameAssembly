//! Gearman Job Server Protocol (`gearman`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gearman` and all 15 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gearman`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "req",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "res",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cando",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "cantdo",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "submitjob",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "grabjob",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "jobassign",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "workcomplete",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "workerid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "funcname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "jobhandle",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uniqueid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "datalen",
        kind: FieldKind::U32,
    },
];

/// Parses a `gearman` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gearman_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gearman, "gearman", FIELDS, input)
}
