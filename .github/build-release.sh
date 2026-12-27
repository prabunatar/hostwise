#!/usr/bin/env bash
# Builds the files that people download, for every system, into the folder "dist".
# Try it with: bash .github/build-release.sh v0.0.0-test
set -euo pipefail
version=${1:?"which version? For example v0.1.0"}
export CGO_ENABLED=0 # so that one file is all you need

rm -rf dist && mkdir dist
for os in windows darwin linux; do
  for arch in amd64 arm64; do
    name="hostwise-${os/darwin/macos}-$arch"
    if [ "$os" = windows ]; then name="$name.exe"; fi
    GOOS=$os GOARCH=$arch go build -trimpath -ldflags "-s -w -X main.version=$version" -o "dist/$name" .
  done
done

# Hostwise contains code by others. Their licenses ask us to pass on these texts.
# The one in golang.org/x/sys is also the license of Go itself.
{
  echo "Hostwise" && echo && cat LICENSE
  for module in go.yaml.in/yaml/v3 golang.org/x/sys; do
    folder=$(go list -m -f '{{.Dir}}' "$module")
    for text in LICENSE NOTICE; do
      if [ -f "$folder/$text" ]; then printf '\n\n%s (%s)\n\n' "$module" "$text" && cat "$folder/$text"; fi
    done
  done
} > dist/LICENSES.txt

# Fingerprints, so that people can check that their download is complete and unchanged.
cd dist && sha256sum -- * > SHA256SUMS
