//! Oblivious DNS over HTTPS (ODoH) (`odoh`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `odoh` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `odoh`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uri",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "keyid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "encrypted",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
];

/// Parses a `odoh` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_odoh_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Odoh, "odoh", FIELDS, input)
}
