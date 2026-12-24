//! Nasdaq SoupBinTCP 4.0 (`soupbintcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `soupbintcp` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `soupbintcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pktlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "username",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "password",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "session",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "seqnum",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rejectcode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `soupbintcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_soupbintcp_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Soupbintcp, "soupbintcp", FIELDS, input)
}
