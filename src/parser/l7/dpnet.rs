//! Microsoft DirectPlay 8 Protocol (`dpnet`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dpnet` and all 8 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dpnet`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "lead",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "cmd",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "flags",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "seqno",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "nrseq",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "appguid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `dpnet` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dpnet_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dpnet, "dpnet", FIELDS, input)
}
