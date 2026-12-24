//! PPP Multiplexing Control Protocol (`pppmuxcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pppmuxcp` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pppmuxcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ident",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "defaultpid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "optdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pppmuxcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pppmuxcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pppmuxcp, "pppmuxcp", FIELDS, input)
}
