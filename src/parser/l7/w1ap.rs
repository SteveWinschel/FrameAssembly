//! 3GPP W1AP (NG-RAN ng-eNB CU-DU) (`w1ap`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `w1ap` and all 4 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `w1ap`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pdukind",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "proccode",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "criticality",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "ies",
        kind: FieldKind::Hex,
    },
];

/// Parses a `w1ap` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_w1ap_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::W1ap, "w1ap", FIELDS, input)
}
