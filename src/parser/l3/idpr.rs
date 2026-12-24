//! Inter-Domain Policy Routing Protocol (IDPR) (`idpr`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `idpr` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `idpr`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "version",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "mtype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "msglen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "pathid",
        kind: FieldKind::U32,
    },
];

/// Parses a `idpr` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_idpr_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Idpr, "idpr", FIELDS, input)
}
