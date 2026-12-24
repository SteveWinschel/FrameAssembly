//! OMA UserPlane Location Protocol (SUPL) (`ulp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ulp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ulp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "major",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "minor",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "servind",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "suplinit",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "suplstart",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "suplresp",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "suplposinit",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "suplpos",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "suplend",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msisdn",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "imsi",
        kind: FieldKind::Str,
    },
];

/// Parses a `ulp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ulp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ulp, "ulp", FIELDS, input)
}
