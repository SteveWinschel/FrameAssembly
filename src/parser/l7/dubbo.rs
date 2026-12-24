//! Apache Dubbo Binary RPC (`dubbo`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dubbo` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dubbo`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "magic",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "reqflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "twoway",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "evflag",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "serialid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "status",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dubbo` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dubbo_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dubbo, "dubbo", FIELDS, input)
}
