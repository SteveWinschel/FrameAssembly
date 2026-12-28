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
ARCHIVE_PATH="${REPO_ROOT}/temp/frameassembly-ai-dataset-3.9.2.zip"

if [[ ! -d "${DATASET_DIR}" ]]; then
  echo "Missing ${DATASET_DIR}. Run the dataset generator first." >&2
  exit 1
fi

echo "Planned dataset publication steps (55,000 records, 7 configs / 13 splits, from ${DATASET_DIR}):"
echo "  1. Hugging Face Hub:"
echo "     hf upload SteveWinschel/frameassembly-ai-dataset ./datasets . --repo-type dataset --commit-message \"FrameAssembly AI Dataset v3.9.2 (55K rows, 7 configs / 13 splits)\" --exclude \"dataset-metadata.json\" --exclude \".zenodo.json\" --exclude \"*.parquet\" --exclude \"parquet/*\""
echo "  2. Kaggle Datasets (staged clean bundle, idempotent create/version):"
echo "     cp -R datasets/dataset-metadata.json datasets/README.md datasets/LICENSE datasets/CITATION.cff datasets/croissant.json datasets/protocols.json datasets/grammars datasets/data \"\${KAGGLE_STAGE}/\""
echo "     # Checks status without hiding auth/network/403 errors; only explicit 404/not-found triggers create."
echo "     # Note: \`kaggle datasets create\` defaults to private; pass -u/--public only for public release."
echo "     if STATUS_OUT=\"\$(kaggle datasets status stevewinschel/frameassembly-ai-dataset 2>&1)\"; then"
echo "       kaggle datasets version -p \"\${KAGGLE_STAGE}\" -m \"FrameAssembly v3.9.2\" --dir-mode zip"
echo "     else"
echo "       STATUS_RC=\$?"
echo "       # Only create when status explicitly reports 404/not-found; otherwise abort loudly."
echo "       kaggle datasets create -p \"\${KAGGLE_STAGE}\" --dir-mode zip"
echo "     fi"
echo "  3. Zenodo archive bundle:"
echo "     mkdir -p \"${REPO_ROOT}/temp\" && rm -f \"${ARCHIVE_PATH}\""
echo "     (cd ./datasets && zip -r -X \"${ARCHIVE_PATH}\" README.md LICENSE CITATION.cff croissant.json protocols.json grammars data)"
echo "     # Upload ${ARCHIVE_PATH} alongside datasets/.zenodo.json via the InvenioRDM Records API (/api/records)"
echo "     # (legacy /api/deposit/depositions is deprecated) or web UI; dry-test on sandbox.zenodo.org before"
echo "     # minting immutable DOIs."

if [[ "${EXECUTE}" != "true" ]]; then
  echo ""
  echo "Dry run only. Re-run with --execute to publish."
  exit 0
fi

cd "${REPO_ROOT}"
python3 contrib/datasets/verify_dataset.py

hf upload SteveWinschel/frameassembly-ai-dataset ./datasets . --repo-type dataset \
  --commit-message "FrameAssembly AI Dataset v3.9.2 (55K rows, 7 configs / 13 splits)" \
  --exclude "dataset-metadata.json" \
  --exclude ".zenodo.json" \
  --exclude "*.parquet" \
  --exclude "parquet/*"

KAGGLE_STAGE="$(mktemp -d)"
trap 'rm -rf -- "${KAGGLE_STAGE}"' EXIT
cp -R datasets/dataset-metadata.json datasets/README.md datasets/LICENSE datasets/CITATION.cff datasets/croissant.json datasets/protocols.json datasets/grammars datasets/data "${KAGGLE_STAGE}/"
STATUS_OUT=""
if STATUS_OUT="$(kaggle datasets status stevewinschel/frameassembly-ai-dataset 2>&1)"; then
  kaggle datasets version -p "${KAGGLE_STAGE}" -m "FrameAssembly v3.9.2" --dir-mode zip
else
  STATUS_RC=$?
  if printf '%s\n' "${STATUS_OUT}" | grep -Eiq '(^|[^0-9])404([^0-9]|$)|not[[:space:]]+found|does[[:space:]]+not[[:space:]]+exist'; then
    # Note: `kaggle datasets create` defaults to private; pass -u/--public only when publishing publicly.
    kaggle datasets create -p "${KAGGLE_STAGE}" --dir-mode zip
  else
    echo "kaggle datasets status failed (exit ${STATUS_RC}): ${STATUS_OUT}" >&2
    exit "${STATUS_RC}"
  fi
fi

mkdir -p "${REPO_ROOT}/temp"
rm -f "${ARCHIVE_PATH}"
(cd ./datasets && zip -r -X "${ARCHIVE_PATH}" README.md LICENSE CITATION.cff croissant.json protocols.json grammars data)
echo "Done. Upload ${ARCHIVE_PATH} to Zenodo via the InvenioRDM Records API (/api/records; legacy /api/deposit/depositions is deprecated) or web UI, using metadata from datasets/.zenodo.json (dry-test on sandbox.zenodo.org before minting immutable DOIs)."
