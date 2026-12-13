"""The organization scan behind benchmarks/org_scan/README.md (December 12, 2026).

    python benchmarks/org_scan/run.py OUTDIR

Runs ``depquiet org --deep`` logic over each organization below (repositories pushed in the
last 60 days, at most 100 per organization) and writes one JSON file per organization to
OUTDIR. Already written organizations are skipped, so a stopped run resumes. The output names
repositories; it stays local, and only counts are published.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from depquiet import orgscan

ORGS = [
    *[
        "microsoft",
        "google",
        "google-deepmind",
        "google-research",
        "googleapis",
        "GoogleCloudPlatform",
    ],
    *[
        "facebook",
        "facebookresearch",
        "meta-llama",
        "pytorch",
        "aws",
        "awslabs",
        "aws-samples",
        "amzn",
    ],
    *[
        "amazon-science",
        "NVIDIA",
        "apple",
        "IBM",
        "Netflix",
        "uber",
        "lyft",
        "airbnb",
        "stripe",
        "Shopify",
        "square",
    ],
    *[
        "block",
        "twitter",
        "linkedin",
        "salesforce",
        "oracle",
        "intel",
        "Azure",
        "Azure-Samples",
        "openai",
    ],
    *["anthropics", "huggingface", "databricks", "snowflakedb", "elastic", "redis", "mongodb"],
    *[
        "confluentinc",
        "DataDog",
        "getsentry",
        "grafana",
        "cloudflare",
        "vercel",
        "hashicorp",
        "docker",
    ],
    *[
        "mozilla",
        "canonical",
        "spotify",
        "pinterest",
        "dropbox",
        "zillow",
        "Yelp",
        "etsy",
        "paypal",
        "adobe",
        "SAP",
    ],
    *[
        "SAP-samples",
        "cisco",
        "vmware",
        "palantir",
        "twilio",
        "atlassian",
        "gitlabhq",
        "github",
        "slackapi",
    ],
    *[
        "zendesk",
        "okta",
        "auth0",
        "HubSpot",
        "intuit",
        "eBay",
        "alibaba",
        "Tencent",
        "bytedance",
        "baidu",
    ],
    *["PaddlePaddle", "deepseek-ai", "mistralai", "cohere-ai", "langchain-ai", "run-llama"],
]


def main() -> None:
    out = Path(sys.argv[1])
    out.mkdir(exist_ok=True)
    for org in ORGS:
        target = out / f"{org}.json"
        if target.exists():
            continue
        start = time.time()
        try:
            results = orgscan.scan(org, days=60, limit=100, deep=True, workers=12)
        except orgscan.OrgScanError as exc:
            print(f"{org}: ERROR {exc}", flush=True)
            continue
        target.write_text(json.dumps([r.to_dict() for r in results]))
        findings = sum(len(r.corrections) for r in results)
        with_locks = sum(bool(r.lockfiles) for r in results)
        print(
            f"{org}: {len(results)} repositories, {with_locks} with a lockfile, "
            f"{findings} findings ({time.time() - start:.0f} s)",
            flush=True,
        )


if __name__ == "__main__":
    main()
