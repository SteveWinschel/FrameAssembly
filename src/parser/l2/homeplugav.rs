//! HomePlug AV / IEEE 1901 Powerline MME (`homeplugav`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `homeplugav` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `homeplugav`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "mmv",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mmtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "fmi",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "nfmi",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fnmi",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "fmsn",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "oui",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "category",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgdir",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "swver",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "nwinfo",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "devcap",
        kind: FieldKind::U8,
    },
];

/// Parses a `homeplugav` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_homeplugav_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Homeplugav, "homeplugav", FIELDS, input)
}
