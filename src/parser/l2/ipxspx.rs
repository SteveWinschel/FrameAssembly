//! Novell Sequenced Packet Exchange (SPX) (`ipxspx`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipxspx` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipxspx`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "connctrl",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "srcconn",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "dstconn",
        kind: FieldKind::U16,
    },
];

/// Parses a `ipxspx` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipxspx_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipxspx, "ipxspx", FIELDS, input)
}
