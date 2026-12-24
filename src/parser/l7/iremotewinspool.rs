//! MS-PAR IRemoteWinspool Print Spooler (`iremotewinspool`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `iremotewinspool` and all 3 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `iremotewinspool`.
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

/// Parses a `iremotewinspool` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_iremotewinspool_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Iremotewinspool, "iremotewinspool", FIELDS, input)
}
