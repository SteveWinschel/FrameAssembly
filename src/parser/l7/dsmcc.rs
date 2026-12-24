//! MPEG DSM-CC (Digital Storage Media Command & Control) (`dsmcc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dsmcc` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dsmcc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "discriminator",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dsctype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "adaptlen",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "moduleid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "modulever",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "blocknum",
        kind: FieldKind::U16,
    },
];

/// Parses a `dsmcc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dsmcc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dsmcc, "dsmcc", FIELDS, input)
}
