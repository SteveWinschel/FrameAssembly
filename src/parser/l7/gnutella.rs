//! Gnutella P2P Protocol (`gnutella`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gnutella` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gnutella`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "mode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "descid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "desctype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "gttl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hops",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "pongport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pongip",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "files",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "kbytes",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "search",
        kind: FieldKind::Str,
    },
];

/// Parses a `gnutella` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gnutella_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gnutella, "gnutella", FIELDS, input)
}
