//! CVS Password Server Protocol (cvspserver) (`cvspserver`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `cvspserver` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `cvspserver`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "auth",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "verify",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "root",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "username",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "validresp",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "directory",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "entry",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "argument",
        kind: FieldKind::Str,
    },
];

/// Parses a `cvspserver` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_cvspserver_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Cvspserver, "cvspserver", FIELDS, input)
}
