//! gNMI (gRPC Network Management Interface) (`gnmi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `gnmi` and all 7 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `gnmi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rpc",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "path",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "encoding",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "submode",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "interval",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "streamid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
];

/// Parses a `gnmi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_gnmi_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Gnmi, "gnmi", FIELDS, input)
}
