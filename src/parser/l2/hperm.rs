//! HP Encapsulated Remote Mirroring (`hperm`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `hperm` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `hperm`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "priority",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cfi",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "vlanid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tagged",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "innerbytes",
        kind: FieldKind::Hex,
    },
];

/// Parses a `hperm` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_hperm_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Hperm, "hperm", FIELDS, input)
}
