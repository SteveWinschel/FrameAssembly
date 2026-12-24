//! HPFEEDS Honeypot Feeds Protocol (`hpfeeds`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hpfeeds` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hpfeeds`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "server",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "ident",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "channel",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "secret",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "errmsg",
        kind: FieldKind::Str,
    },
];

/// Parses a `hpfeeds` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hpfeeds_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hpfeeds, "hpfeeds", FIELDS, input)
}
