//! DCOM ISystemActivator Resolver (`isystemactivator`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `isystemactivator` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `isystemactivator`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "ifuuid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "ifver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "opnum",
        kind: FieldKind::U16,
    },
];

/// Parses a `isystemactivator` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_isystemactivator_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(
        Protocol::Isystemactivator,
        "isystemactivator",
        FIELDS,
        input,
    )
}
