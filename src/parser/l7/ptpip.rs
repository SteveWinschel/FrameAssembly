//! Picture Transfer Protocol over IP (PTP/IP) (`ptpip`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `ptpip` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `ptpip`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pkttype",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "guid",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "hostname",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "sessionid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "connnum",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "opcode",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "txid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "dataphase",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "data",
        kind: FieldKind::Hex,
    },
];

/// Parses a `ptpip` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_ptpip_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Ptpip, "ptpip", FIELDS, input)
}
