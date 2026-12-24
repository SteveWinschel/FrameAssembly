//! DICOM Upper Layer Protocol (`dicom`) winnow parser combinators.
//!
//! Uses a declarative `FieldSpec` table across `dicom` and all 13 optional modifiers.

use winnow::ModalResult as PResult;

use crate::ast::Protocol;
use crate::parser::schema::{FieldKind, FieldSpec, parse_schema_field};
use crate::parser::{ParsedField, Stream};

/// Declarative modifier table for `dicom`.
const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "pdutype",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "dicomver",
        kind: FieldKind::U16,
    },
    FieldSpec {
        name: "calledae",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "callingae",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "appctx",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "pcid",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "abstractsyntax",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "transfersyntax",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "maxpdu",
        kind: FieldKind::U32,
    },
    FieldSpec {
        name: "impluid",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "implver",
        kind: FieldKind::Str,
    },
    FieldSpec {
        name: "rejectresult",
        kind: FieldKind::U8,
    },
    FieldSpec {
        name: "abortreason",
        kind: FieldKind::U8,
    },
];

/// Parses a `dicom` protocol declaration or protocol-scoped modifier.
pub(crate) fn parse_dicom_field<'i, 'a>(input: &mut Stream<'i, 'a>) -> PResult<ParsedField<'a>> {
    parse_schema_field(Protocol::Dicom, "dicom", FIELDS, input)
}
