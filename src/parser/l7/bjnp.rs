//! Canon BJNP Printing/Scanning Protocol (`bjnp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bjnp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bjnp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "devtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmdcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "discover",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "printjob",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "getstatus",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "response",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "paylen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `bjnp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bjnp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bjnp, "bjnp", FIELDS, input)
}
