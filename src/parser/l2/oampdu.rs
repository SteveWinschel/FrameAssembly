//! IEEE 802.3ah Ethernet OAM PDU (`oampdu`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `oampdu` and all 2 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `oampdu`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "flags",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "code",
        kind: FieldKind::U8,
    },
];

/// Parses a `oampdu` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_oampdu_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Oampdu, "oampdu", FIELDS, input)
}
