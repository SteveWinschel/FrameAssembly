//! PPP IPv6 Control Protocol (`ipv6cp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ipv6cp` and all 5 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ipv6cp`.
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
        name: "ifaceid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "optdata",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ipv6cp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ipv6cp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ipv6cp, "ipv6cp", FIELDS, input)
}
