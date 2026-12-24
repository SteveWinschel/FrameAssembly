//! Nano Cryptocurrency P2P Protocol (`nano`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nano` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nano`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "network",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "vermax",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "verusing",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "vermin",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "extensions",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "peercount",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "peerip",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "peerport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `nano` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nano_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nano, "nano", FIELDS, input)
}
