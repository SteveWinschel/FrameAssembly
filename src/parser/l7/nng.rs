//! NNG / nanomsg Scalability Protocols (SP) (`nng`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `nng` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `nng`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "spmagic",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "spproto",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "spreserved",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msglen",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "msgdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `nng` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_nng_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Nng, "nng", FIELDS, input)
}
