//! BSD Remote Shell Protocol (rsh) (`rsh`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `rsh` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `rsh`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "stderrport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "clientuser",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "serveruser",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "streamdata",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "errbyte",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "errtext",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "noclientnul",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "stdoutmode",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "keepalive",
        kind: FieldKind::Flag,
    },
];

/// Parses a `rsh` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_rsh_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Rsh, "rsh", FIELDS, input)
}
