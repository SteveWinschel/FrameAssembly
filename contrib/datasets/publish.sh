#!/usr/bin/env bash
set -euo pipefail

EXECUTE=false
if [[ "${1:-}" == "--execute" ]]; then
  EXECUTE=true
elif [[ $# -gt 0 ]]; then
  echo "Usage: $0 [--execute]" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DATASET_DIR="${REPO_ROOT}/datasets"
ARCHIVE_PATH="${REPO_ROOT}/temp/frameassembly-ai-dataset-3.7.0.zip"

if [[ ! -d "${DATASET_DIR}" ]]; then
  echo "Missing ${DATASET_DIR}. Run the dataset generator first." >&2
  exit 1
fi

echo "Planned dataset publication steps (from ${DATASET_DIR}):"
echo "  1. Hugging Face Hub:"
echo "     hf upload SteveWinschel/frameassembly-ai-dataset ./datasets . --repo-type dataset --exclude \"dataset-metadata.json\" --exclude \".zenodo.json\" --exclude \"*.parquet\" --exclude \"parquet/*\""
echo "  2. Kaggle Datasets (staged clean bundle, idempotent create/version):"
echo "     if kaggle datasets status stevewinschel/frameassembly-ai-dataset >/dev/null 2>&1; then"
echo "       kaggle datasets version -p \"\${KAGGLE_STAGE}\" -m \"FrameAssembly v3.7.0\" --dir-mode zip"
echo "     else"
echo "       kaggle datasets create -p \"\${KAGGLE_STAGE}\" --dir-mode zip"
echo "     fi"
echo "  3. Zenodo archive bundle:"
echo "     mkdir -p \"${REPO_ROOT}/temp\" && rm -f \"${ARCHIVE_PATH}\""
echo "     (cd ./datasets && zip -r -X \"${ARCHIVE_PATH}\" README.md LICENSE CITATION.cff croissant.json grammars data)"
echo "     # Upload ${ARCHIVE_PATH} alongside datasets/.zenodo.json via Zenodo Deposit API or web UI."

if [[ "${EXECUTE}" != "true" ]]; then
  echo ""
  echo "Dry run only. Re-run with --execute to publish."
  exit 0
fi

cd "${REPO_ROOT}"
python3 contrib/datasets/verify_dataset.py

hf upload SteveWinschel/frameassembly-ai-dataset ./datasets . --repo-type dataset \
  --exclude "dataset-metadata.json" \
  --exclude ".zenodo.json" \
  --exclude "*.parquet" \
  --exclude "parquet/*"

KAGGLE_STAGE="$(mktemp -d)"
trap 'rm -rf -- "${KAGGLE_STAGE}"' EXIT
cp -R datasets/dataset-metadata.json datasets/README.md datasets/LICENSE datasets/CITATION.cff datasets/croissant.json datasets/grammars datasets/data "${KAGGLE_STAGE}/"
if kaggle datasets status stevewinschel/frameassembly-ai-dataset >/dev/null 2>&1; then
  kaggle datasets version -p "${KAGGLE_STAGE}" -m "FrameAssembly v3.7.0" --dir-mode zip
else
  kaggle datasets create -p "${KAGGLE_STAGE}" --dir-mode zip
fi

mkdir -p "${REPO_ROOT}/temp"
rm -f "${ARCHIVE_PATH}"
(cd ./datasets && zip -r -X "${ARCHIVE_PATH}" README.md LICENSE CITATION.cff croissant.json grammars data)
echo "Done. Upload ${ARCHIVE_PATH} to Zenodo using metadata from datasets/.zenodo.json."
