# Example: Trivy Container Scan

This example reads a saved Trivy JSON report with three npm findings and one Alpine package finding.

## Run the example

From the directory containing `trivy-output.json`, run this command with uv installed.

```bash
uvx --from depquiet==0.65.1 depquiet --stdin --offline < trivy-output.json
```

You can also try it from any directory in Bash by downloading the sample into a temporary directory.

```bash
demo_dir="$(mktemp -d)"
curl -fsSL https://raw.githubusercontent.com/samuelrojas-dev/depquiet/v0.65.1/examples/trivy-container/trivy-output.json \
  -o "$demo_dir/trivy-output.json" &&
  uvx --from depquiet==0.65.1 depquiet --stdin --offline --path "$demo_dir" < "$demo_dir/trivy-output.json"
```

## What happens

With this sample, depquiet 0.65.1 prints `Total: 3 alerts — 3 actionable` and exits with code `1`.
The suggested versions below come from the saved report.

| Finding | Package | Result |
| --- | --- | --- |
| CVE-2020-8203 | `lodash` | Action required. Update to `4.17.19`. |
| CVE-2024-29041 | `express` | Action required. Update to `4.19.2`. |
| CVE-2022-46175 | `json5` | Action required. Update to `1.0.2`. |
| CVE-2024-5535 | `libssl3` | Skipped. This Alpine package is in Trivy's `os-pkgs` results. |
