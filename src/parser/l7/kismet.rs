//! Kismet Client/Server Protocol (`kismet`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `kismet` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `kismet`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "banner",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "time",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "proto",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "clientcmd",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "tag",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "text",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "cmdid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "epoch",
        kind: FieldKind::U32,
    },
];

/// Parses a `kismet` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_kismet_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Kismet, "kismet", FIELDS, input)
}
