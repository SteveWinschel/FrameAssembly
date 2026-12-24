//! libp2p multistream-select 1.0 (`libp2p`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `libp2p` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `libp2p`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "protoid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ls",
        kind: FieldKind::Bool,
    },
    FieldSpec {
        name: "na",
        kind: FieldKind::Bool,
    },
];

/// Parses a `libp2p` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_libp2p_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Libp2p, "libp2p", FIELDS, input)
}
