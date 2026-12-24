//! Aastra/Mitel DECT-over-Ethernet (0xA000) (`dectmitel`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dectmitel` and all 1 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dectmitel`.
const FIELDS: &[FieldSpec] = &[FieldSpec {
    name: "dectdata",
    kind: FieldKind::Hex,
}];

/// Parses a `dectmitel` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dectmitel_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dectmitel, "dectmitel", FIELDS, input)
}
