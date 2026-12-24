//! TiVoConnect Discovery Protocol (`tivoconnect`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `tivoconnect` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `tivoconnect`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "platform",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "machine",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "identity",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "services",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "swversion",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "crlf",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "tcp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "extra",
        kind: FieldKind::Str,
    },
];

/// Parses a `tivoconnect` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_tivoconnect_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Tivoconnect, "tivoconnect", FIELDS, input)
}
