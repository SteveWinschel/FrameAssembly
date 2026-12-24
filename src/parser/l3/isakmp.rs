//! ISAKMP / IKEv1 (`isakmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `isakmp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `isakmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ispi",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "rspi",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "nextpayload",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "majorver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "minorver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "exchangetype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "doi",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "situation",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "vendorid",
        kind: FieldKind::Hex,
    },
];

/// Parses a `isakmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_isakmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Isakmp, "isakmp", FIELDS, input)
}
