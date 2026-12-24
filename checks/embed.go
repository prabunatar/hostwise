// Package checks packs the YAML files in this folder into the program itself,
// so people only ever have to download one file.
package checks

import "embed"

//go:embed *.yaml
var Files embed.FS
