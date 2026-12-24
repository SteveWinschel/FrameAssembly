//! Mitel DECT RFP/OMM Control (`dectmitelrfp`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dectmitelrfp` and all 10 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dectmitelrfp`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "nack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "ctrlack",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "heartbeat",
        kind: FieldKind::Flag,
    },
    FieldSpec {
        name: "msgtype",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "callid",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "rejectreason",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "rfpid",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "body",
        kind: FieldKind::Hex,
    },
    FieldSpec {
        name: "msglen",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "version",
        kind: FieldKind::U16,
    },
];

/// Parses a `dectmitelrfp` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dectmitelrfp_field<'i, 'a>(
    input: &mut Stream<'i, 'a>,
) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dectmitelrfp, "dectmitelrfp", FIELDS, input)
}
