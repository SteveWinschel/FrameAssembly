//! DTCP-IP Content Protection Protocol (`dtcpip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dtcpip` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dtcpip`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "typeid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "length",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "ctype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "category",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "akeid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "subfunc",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dtcpip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dtcpip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dtcpip, "dtcpip", FIELDS, input)
}
