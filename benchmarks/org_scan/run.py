"""The organization scan behind benchmarks/org_scan/README.md (December 12, 2026).

    python benchmarks/org_scan/run.py OUTDIR

Runs ``depquiet org --deep`` logic over each organization below (repositories pushed in the
last 60 days, at most 100 per organization) and writes one JSON file per organization to
OUTDIR. Already written organizations are skipped, so a stopped run resumes. The output names
repositories; it stays local, and only counts are published.
"""

import json
import sys
import time
from pathlib import Path
from depquiet import orgscan
ORGS = """microsoft google google-deepmind google-research googleapis GoogleCloudPlatform facebook facebookresearch
meta-llama pytorch aws awslabs aws-samples amzn amazon-science NVIDIA apple IBM Netflix uber lyft airbnb stripe
Shopify square block twitter linkedin salesforce oracle intel Azure Azure-Samples openai anthropics huggingface
databricks snowflakedb elastic redis mongodb confluentinc DataDog getsentry grafana cloudflare vercel hashicorp
docker mozilla canonical spotify pinterest dropbox zillow Yelp etsy paypal adobe SAP SAP-samples cisco vmware
palantir twilio atlassian gitlabhq github slackapi zendesk okta auth0 HubSpot intuit eBay alibaba Tencent
bytedance baidu PaddlePaddle deepseek-ai mistralai cohere-ai langchain-ai run-llama""".split()
out = Path(sys.argv[1]); out.mkdir(exist_ok=True)
for org in ORGS:
    f = out / f"{org}.json"
    if f.exists(): continue
    t = time.time()
    try:
        res = orgscan.scan(org, days=60, limit=100, deep=True, workers=12)
        f.write_text(json.dumps([r.to_dict() for r in res]))
        n = sum(len(r.corrections) for r in res); u = sum(r.uv_lock_uncovered for r in res)
        print(f"{org}: {len(res)} repos, {sum(bool(r.lockfiles) for r in res)} with locks, {n} findings, {u} uv-uncovered, {sum(bool(r.problem) for r in res)} unchecked ({time.time()-t:.0f}s)", flush=True)
    except Exception as e:
        print(f"{org}: ERROR {e}", flush=True)
