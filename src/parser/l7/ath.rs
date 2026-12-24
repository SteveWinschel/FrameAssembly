//! Apache Tribes Heartbeat Protocol (`ath`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ath` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ath`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "alivetime",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "memberport",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "secureport",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "hostip",
        kind: FieldKind::Ipv4,
    },
    FieldSpec {
        name: "commandstr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "domainstr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uniqueid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "memberlen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "badend",
        kind: FieldKind::Flag,
    },
];

/// Parses a `ath` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ath_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ath, "ath", FIELDS, input)
}
