//! ZRTP Media Path Key Negotiation (RFC 6189) (`zrtp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `zrtp` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `zrtp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "sequence",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "cookie",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "sourceid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `zrtp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_zrtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Zrtp, "zrtp", FIELDS, input)
}
