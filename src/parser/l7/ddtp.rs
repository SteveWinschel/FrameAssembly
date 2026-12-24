//! Dynamic DNS Tools Protocol (`ddtp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ddtp` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ddtp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "encrypt",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hostid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ipaddr",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dummy",
        kind: FieldKind::U32,
    },
];

/// Parses a `ddtp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ddtp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ddtp, "ddtp", FIELDS, input)
}
