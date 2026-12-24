//! PKIX Time-Stamp Protocol (TSP) (`pkixtsp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `pkixtsp` and all 12 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `pkixtsp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "hosthdr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "uripath",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "hashalg",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "imprinthex",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "tspver",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "reqpolicy",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "tspnonce",
        kind: FieldKind::U64,
    },
    FieldSpec {
        name: "certreq",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "isreply",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "pkistatus",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "statusstr",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "failinfo",
        kind: FieldKind::U32,
    },
];

/// Parses a `pkixtsp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_pkixtsp_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Pkixtsp, "pkixtsp", FIELDS, input)
}
