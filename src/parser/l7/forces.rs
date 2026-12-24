//! IETF ForCES Protocol (`forces`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `forces` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `forces`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "lenwords",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "srcid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dstid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "correlator",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "tlvtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "tlvlen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `forces` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_forces_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Forces, "forces", FIELDS, input)
}
