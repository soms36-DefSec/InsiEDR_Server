#!/usr/bin/env bash
# Propose an immutable pair of images to a protected GitOps branch.
set -euo pipefail
case "${TARGET_ENV:-}" in staging|production) ;; *) exit 2 ;; esac
[[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ ]]
[[ "$BACKEND" =~ ^ghcr\.io/[a-z0-9-]+/insiedr-backend@sha256:[0-9a-f]{64}$ ]]
[[ "$FRONTEND" =~ ^ghcr\.io/[a-z0-9-]+/insiedr-frontend@sha256:[0-9a-f]{64}$ ]]

if [[ "$TARGET_ENV" == production ]]; then
  staging="$(kubectl kustomize deploy/kubernetes/overlays/staging)"
  if ! grep -Fq "image: $BACKEND" <<< "$staging" || ! grep -Fq "image: $FRONTEND" <<< "$staging"; then
    echo "::error::Merge the staging promotion and verify Argo health before production approval."
    exit 1
  fi
fi

overlay="deploy/kubernetes/overlays/$TARGET_ENV"
python3 - "$overlay/kustomization.yaml" "$BACKEND" "$FRONTEND" <<'PY'
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
manifest = path.read_text()
for component, image in zip(("backend", "frontend"), sys.argv[2:], strict=True):
    repository, digest = image.split("@")
    entry = rf"(  - name: insiedr-{component}\n    newName: [^\n]+\n)    (?:newTag|digest): [^\n]+"
    replacement = f"  - name: insiedr-{component}\n    newName: {repository}\n    digest: {digest}"
    manifest, matches = re.subn(entry, lambda _: replacement, manifest)
    if matches != 1:
        raise SystemExit(f"Expected one {component} entry in {path}, found {matches}")
path.write_text(manifest)
PY
rendered="$(mktemp)"
trap 'rm -f "$rendered"' EXIT
kubectl kustomize "$overlay" > "$rendered"
grep -Fq "image: $BACKEND" "$rendered"
grep -Fq "image: $FRONTEND" "$rendered"

if git diff --quiet -- "$overlay/kustomization.yaml"; then
  echo "Both digests are already promoted."
  exit 0
fi
pair="$(printf '%s\n' "$BACKEND" "$FRONTEND" | sha256sum)"
branch="promote/$TARGET_ENV/$GITHUB_SHA-${pair:0:12}"
if [[ -n "$(gh pr list --head "$branch" --state open --json number --jq '.[0].number // empty')" ]]; then
  echo "Promotion PR is already open."
  exit 0
fi

git config user.name "insiedr-release"
git config user.email "insiedr-release@users.noreply.github.com"
gh auth setup-git
if git ls-remote --exit-code --heads origin "refs/heads/$branch" >/dev/null; then
  git fetch origin "refs/heads/$branch"
  git show "FETCH_HEAD:$overlay/kustomization.yaml" | cmp - "$overlay/kustomization.yaml"
else
  status=$?
  if [[ "$status" != 2 ]]; then exit "$status"; fi
  git switch -c "$branch"
  git add -- "$overlay/kustomization.yaml"
  git commit -m "deploy($TARGET_ENV): promote $GITHUB_SHA"
  git push origin "HEAD:refs/heads/$branch"
fi
gh pr create --base main --head "$branch" \
  --title "Deploy InsiEDR to $TARGET_ENV (${GITHUB_SHA:0:12})" \
  --body "$(printf 'Source commit: `%s`\n\nBackend: `%s`\nFrontend: `%s`\n\nMerging updates the Argo CD desired state.' "$GITHUB_SHA" "$BACKEND" "$FRONTEND")"
