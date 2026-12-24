//! B.A.T.M.A.N. Layer 3 Visualization (`batvis`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `batvis` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `batvis`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "senderip",
        kind: FieldKind::Ip,
    },
    FieldSpec {
        name: "visver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "gwflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tqmax",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "datatype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "tqval",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "netmask",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dataip",
        kind: FieldKind::Ip,
    },
];

/// Parses a `batvis` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_batvis_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Batvis, "batvis", FIELDS, input)
}
