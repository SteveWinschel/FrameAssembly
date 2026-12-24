//! ENEA LINX over TCP (`linxtcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `linxtcp` and all 6 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `linxtcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "oob",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "srcaddr",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dstaddr",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rlnhname",
        kind: FieldKind::Str,
    },
];

/// Parses a `linxtcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_linxtcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Linxtcp, "linxtcp", FIELDS, input)
}
