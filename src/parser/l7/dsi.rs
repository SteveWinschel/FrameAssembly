//! Apple Data Stream Interface (DSI) (`dsi`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dsi` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dsi`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "dsiflags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dsicmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reqid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "erroff",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "totallen",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "reserved",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "attnquantum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "serverquantum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "bodyhex",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "reply",
        kind: FieldKind::Bool,
    },
];

/// Parses a `dsi` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dsi_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dsi, "dsi", FIELDS, input)
}
