#!/usr/bin/env bash
# Build on a clean GitHub-hosted ARM64 runner. Never run on the target.
set -euo pipefail
[[ $(uname -m) == aarch64 && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
root=$PWD
work=$(mktemp -d)
bundle=$work/bundle
mkdir -p "$bundle"/{ssh-mcp/runtime/{bin,lib},openai-tunnel/bin,deploy,evidence}
cp -R deploy/embedded "$bundle/deploy/"
git rev-parse HEAD > "$bundle/evidence/application-commit"
cd "$bundle/evidence"
release=v0.0.23
commit=72a71696e39463b60e1b9a9eb87fe98d75c3aec1
stem=tunnel-client-runtime-$release-linux-arm64
proof=tunnel-client-$release-provenance.sigstore.json
base=https://github.com/openai/tunnel-client/releases/download/$release
curl -fsSLO --retry 3 "$base/$proof"
for asset in "$stem.zip" "$stem.spdx.json" "$stem-licenses.txt" SHA256SUMS.txt; do
  curl -fsSLO --retry 3 "$base/$asset"
  gh attestation verify "$asset" --bundle "$proof" --repo openai/tunnel-client \
    --signer-workflow openai/tunnel-client/.github/workflows/release.yml \
    --source-ref "refs/tags/$release" --source-digest "$commit" --signer-digest "$commit" \
    --predicate-type https://slsa.dev/provenance/v1 --deny-self-hosted-runners
done
echo "ce2dd7b6b1a33ec09fdd6ea44879ed86ed1ff7170dc24f3b3ac7f31134e84fff  $stem.zip" | sha256sum -c -
sha256sum -c --ignore-missing SHA256SUMS.txt
git clone -q --depth 1 --branch "$release" https://github.com/openai/tunnel-client.git "$work/upstream"
[[ $(git -C "$work/upstream" rev-parse HEAD) == "$commit" ]]
"$work/upstream/scripts/verify_release_archive.sh" --flavor runtime \
  --archive "$PWD/$stem.zip" --sbom "$PWD/$stem.spdx.json" --checksums "$PWD/SHA256SUMS.txt"
unzip -q "$stem.zip" -d "$work/client"
mv "$stem.zip" "$work/"
client=$bundle/openai-tunnel/bin/tunnel-client
binary=$(find "$work/client" -type f -name tunnel-client-runtime)
install -m755 "$binary" "$client"
cp "$work/client/LICENSE" "$work/client/NOTICE" "$bundle/openai-tunnel/"
cp "$work/client/LICENSE" "$work/client/NOTICE" "$bundle/openai-tunnel/"
readelf -l "$client" > tunnel-elf.txt
if grep -q INTERP tunnel-elf.txt; then exit 1; fi
"$client" run --help >/dev/null

# Official node:24.24.0-alpine3.24 manifest from docker-library/repo-info.
image=docker.io/library/node@sha256:0a86784c21bbebb1d901d01fcfb06659da580c0d7e81a712d93e4fa2fb3a89f0
echo "$image" > node-image.txt
cd "$root"
git archive HEAD | tar -x -C "$work" --one-top-level=app
docker run --rm -i --platform linux/arm64 --user "$(id -u):$(id -g)" \
  -v "$work/app:/app" -v "$bundle/ssh-mcp:/dest" -w /app -e HOME=/tmp "$image" sh -eu <<'BUILD'
test "$(node -v)" = v24.24.0
npm ci --ignore-scripts
npm run typecheck
npm run build
sh scripts/test-embedded-keygen.sh
sh scripts/test-embedded-probe.sh
npm audit --omit=dev --omit=optional --audit-level=high
cp scripts/test-embedded.mjs /dest/test-embedded.mjs
cp -R build package.json package-lock.json LICENSE* /dest/
cd /dest
npm ci --ignore-scripts --omit=dev --omit=optional
cp /usr/local/bin/node runtime/bin/
for lib in libatomic.so.1 libgcc_s.so.1 libstdc++.so.6; do
  cp -L "/usr/lib/$lib" runtime/lib/
done
export LD_LIBRARY_PATH=/dest/runtime/lib SSH_MCP_DISABLE_MAIN=1
ldd runtime/bin/node
runtime/bin/node --input-type=module <<'JS'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createRequire } from 'node:module'
assert.equal(process.arch, 'arm64')
assert.equal(process.report.getReport().header.glibcVersionRuntime, undefined)
assert.equal(randomBytes(16).length, 16)
assert.ok(new Intl.DateTimeFormat().format(new Date()))
for (const dep of Object.keys(createRequire(import.meta.url)('./package.json').dependencies)) {
  if (dep !== '@modelcontextprotocol/sdk') await import(dep)
}
await import('@modelcontextprotocol/sdk/server/mcp.js')
await import('./build/index.js')
JS
unset SSH_MCP_DISABLE_MAIN
runtime/bin/node test-embedded.mjs
BUILD
readelf -hld "$bundle/ssh-mcp/runtime/bin/node" > "$bundle/evidence/node-elf.txt"
grep -q 'ld-musl-aarch64.so.1' "$bundle/evidence/node-elf.txt"
mkdir out
tar -C "$bundle" -czf out/embedded-linux-arm64.tar.gz .
cd out
sha256sum embedded-linux-arm64.tar.gz | tee SHA256SUMS.txt
