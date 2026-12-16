# govulncheck fixtures

Real `govulncheck -format json` output, copied from the golden test files of
golang.org/x/vuln v1.11.0 (`cmd/govulncheck/testdata`), under the license in
`LICENSE-golang-x-vuln`. Each file is the output of one command there:

| File | Command (from the golden file) |
|---|---|
| `source_call.json` | `govulncheck -format json ./...` (symbol level, the default) |
| `source_package.json` | `govulncheck -format json -scan package .` |
| `source_module.json` | `govulncheck -format json -scan module` |
| `binary_call.json` | `govulncheck -format json -mode binary <binary>` |
| `source_stdlib.json` | `govulncheck -format json .` on a program calling `net/http` |

One change: the golden files write the stdlib frame's offset, line and column
as `<o>`, `<l>` and `<c>` (they vary by Go version); `source_stdlib.json` has
`0` in their place so the stream is valid JSON.
