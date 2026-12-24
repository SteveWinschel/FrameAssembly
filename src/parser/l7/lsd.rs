//! BitTorrent Local Service Discovery (`lsd`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `lsd` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `lsd`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "port",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "infohash",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "cookie",
        kind: FieldKind::Str,
    },
];

/// Parses a `lsd` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_lsd_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Lsd, "lsd", FIELDS, input)
}
