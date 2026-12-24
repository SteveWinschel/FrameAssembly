//! Monero Levin P2P Protocol (`monero`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `monero` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `monero`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "signature",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "expectresp",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "command",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "retcode",
        kind: FieldKind::I32,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `monero` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_monero_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Monero, "monero", FIELDS, input)
}
