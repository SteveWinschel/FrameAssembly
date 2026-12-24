//! PacketCable Call Content Connection (pkt_ccc) (`pktccc`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pktccc` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pktccc`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "cccid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "ts",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `pktccc` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pktccc_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pktccc, "pktccc", FIELDS, input)
}
