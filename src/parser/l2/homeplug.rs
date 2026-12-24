//! HomePlug 1.0 Powerline MAC Management (`homeplug`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `homeplug` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `homeplug`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nummme",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mctrlres",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mev",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mmtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mel",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tone",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "txrate",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "rxrate",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "netflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "keytype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "padlen",
        kind: FieldKind::U8,
    },
];

/// Parses a `homeplug` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_homeplug_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Homeplug, "homeplug", FIELDS, input)
}
