//! PPP IP Control Protocol (`pppipcp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pppipcp` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pppipcp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ident",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ipaddr",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "pridns",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "secdns",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "optdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pppipcp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pppipcp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pppipcp, "pppipcp", FIELDS, input)
}
