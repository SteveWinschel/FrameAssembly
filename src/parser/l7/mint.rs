//! Media Independent Network Transport (MINT) (`mint`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `mint` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `mint`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "mintttl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrunk1",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "hdrunk2",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "mdstport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msrcport",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ctrl",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "vlanid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
];

/// Parses a `mint` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_mint_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Mint, "mint", FIELDS, input)
}
