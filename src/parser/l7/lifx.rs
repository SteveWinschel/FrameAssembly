//! LIFX LAN Protocol (`lifx`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lifx` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lifx`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "origin",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tagged",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "addressable",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "protocol",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "source",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "target",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "resreq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "ackreq",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `lifx` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lifx_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lifx, "lifx", FIELDS, input)
}
