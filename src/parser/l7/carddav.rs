//! CardDAV vCard Extensions (`carddav`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `carddav` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `carddav`.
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
        name: "depth",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "addressbook",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Str,
    },
];

/// Parses a `carddav` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_carddav_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Carddav, "carddav", FIELDS, input)
}
