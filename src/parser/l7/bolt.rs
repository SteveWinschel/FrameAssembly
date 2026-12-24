//! Neo4j Bolt Graph Database Protocol (`bolt`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `bolt` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `bolt`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ver1",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ver2",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ver3",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ver4",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sigbyte",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cypher",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "useragent",
        kind: FieldKind::Str,
    },
];

/// Parses a `bolt` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_bolt_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Bolt, "bolt", FIELDS, input)
}
