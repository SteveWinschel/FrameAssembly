//! Open Charge Point Protocol (OCPP 1.6J/2.0.1) (`ocpp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ocpp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ocpp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ocppver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msguniqid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "action",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "errcode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "errdesc",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "chargebox",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "connectorid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "idtag",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "jsonbody",
        kind: FieldKind::Str,
    },
];

/// Parses a `ocpp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ocpp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ocpp, "ocpp", FIELDS, input)
}
