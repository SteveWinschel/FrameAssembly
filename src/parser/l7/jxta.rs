//! JXTA P2P (`jxta`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `jxta` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `jxta`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dstaddr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "pubaddr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "peerid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "noprop",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "msgver",
        kind: FieldKind::Str,
    },
];

/// Parses a `jxta` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_jxta_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Jxta, "jxta", FIELDS, input)
}
