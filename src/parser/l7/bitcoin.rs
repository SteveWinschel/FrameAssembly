//! Bitcoin P2P Network Protocol (`bitcoin`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bitcoin` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bitcoin`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "checksum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "protover",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "services",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "useragent",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "startheight",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "nonce",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `bitcoin` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bitcoin_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bitcoin, "bitcoin", FIELDS, input)
}
