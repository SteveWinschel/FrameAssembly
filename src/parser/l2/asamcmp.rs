//! ASAM Capture Module Protocol (CMP) (`asamcmp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `asamcmp` and all 11 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `asamcmp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "deviceid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "interfaceid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "timestamp",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "msgpayloadtype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "vendorid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `asamcmp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_asamcmp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Asamcmp, "asamcmp", FIELDS, input)
}
