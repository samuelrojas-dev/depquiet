# Advisories that name the wrong package

Some records in PyPI's advisory database are about another product with a similar name.
PYSEC-2022-43167 names `selenium`, the Python bindings, but the bug is in Selenium Server (Grid), a
Java program that is not in the package. pip-audit still reports it for every selenium 3.x, and
the way to close the alert is an upgrade that has nothing to do with the bug.

depquiet knows 37 of these records. It filters the alert and says what the advisory is really about:

```text
PYSEC-2022-43167 names selenium, but the bug is in Selenium Server (Grid), a Java program. The right
package is org.seleniumhq.selenium:selenium-server (Maven). None of that code was found in the
selenium releases checked.
```

Only the record and versions below are filtered. Other advisories for the same package, and the
same advisory on the right package, keep their alert. The list ships with depquiet, so the check
works offline.

| Record | Names | Is about | Right package |
|---|---|---|---|
| PYSEC-2022-43167 | `selenium` < 4.0.0 | Selenium Server (Grid), a Java program | org.seleniumhq.selenium:selenium-server (Maven) |
| PYSEC-2023-188 | `avro` < 1.11.3 | the Avro Java SDK | org.apache.avro:avro (Maven) |
| PYSEC-2026-26 | `avro` < 1.11.5 | the Avro Java SDK | org.apache.avro:avro-compiler (Maven) |
| PYSEC-2026-2120 | `black` < 26.3.0 | the psf/black GitHub Action | psf/black (GitHub Actions) |
| PYSEC-2021-387 | `dask` < 2021.10.0 | dask.distributed, a separate package | distributed (PyPI) |
| PYSEC-2026-2194 | `langgraph` < 0.3.15 | langgraph-sdk, whose 0.3.15 is not langgraph's | langgraph-sdk (PyPI) |
| PYSEC-2023-136 | `apache-airflow` < 2.4.3 | the Airflow Drill provider | apache-airflow-providers-apache-drill (PyPI) |
| PYSEC-2023-3 | `apache-airflow` < 2.3.2 | the Airflow Drill provider | apache-airflow-providers-apache-drill (PyPI) |
| PYSEC-2023-314 | `apache-airflow` >= 2.0.0, < 3.1.1 | the Airflow Sqoop provider | apache-airflow-providers-apache-sqoop (PyPI) |
| PYSEC-2025-87 | `apache-airflow` < 2.0.0 | the Airflow Edge3 provider | apache-airflow-providers-edge3 (PyPI) |
| PYSEC-2025-101 | `couchbase` < 3.2.6 | Couchbase Sync Gateway, a server written in Go | github.com/couchbase/sync_gateway (Go) |
| PYSEC-2025-102 | `dagster-ge` <= 1.10.14 | dagster itself, not this integration | dagster (PyPI) |
| PYSEC-2022-43189 | `casdoor` < 1.13.1 | the Casdoor server, written in Go | github.com/casdoor/casdoor (Go) |
| PYSEC-2022-43190 | `casdoor` <= 1.97.3 | the Casdoor server, written in Go | github.com/casdoor/casdoor (Go) |
| PYSEC-2017-105, PYSEC-2017-106, PYSEC-2017-107, PYSEC-2017-108, PYSEC-2017-109, PYSEC-2017-110, PYSEC-2017-111 | `apache-atlas` <= 0.0.16 | the Apache Atlas server, a Java program | org.apache.atlas:atlas-common (Maven) |
| PYSEC-2021-876 | `apache-dolphinscheduler` <= 4.1.0 | the Apache DolphinScheduler server, a Java program | org.apache.dolphinscheduler:dolphinscheduler-api (Maven) |
| PYSEC-2023-4 | `apache-dolphinscheduler` < 3.0.2 | the Apache DolphinScheduler server, a Java program | org.apache.dolphinscheduler:dolphinscheduler (Maven) |
| PYSEC-2020-342 | `apache-skywalking` <= 1.3.0 | the Apache SkyWalking server, a Java program | org.apache.skywalking:oap-server (Maven) |
| PYSEC-2022-43060 | `apache-bookkeeper-client` < 4.14.6 | the Apache BookKeeper Java client | org.apache.bookkeeper:bookkeeper-common (Maven) |
| PYSEC-2025-237 | `authentik-client` >= 2025.8.0, < 2025.8.5 or >= 2025.10.0, < 2025.10.2 | the authentik server | goauthentik.io (Go) |
| PYSEC-2025-241 | `ekuiper` <= 2.1.5 | the eKuiper server, written in Go | github.com/lf-edge/ekuiper (Go) |
| PYSEC-2025-126 | `late` <= 1.2.2 | Weblate | weblate (PyPI) |
| PYSEC-2026-3685 | `mcp-server-kubernetes` <= 0.1.6 | an npm package with the same name | mcp-server-kubernetes (npm) |
| PYSEC-2022-43188 | `nextjs` <= 0.0.1 | Next.js | next (npm) |
| PYSEC-2026-3718 | `surrealdb` < 1.0.1 | the SurrealDB server, written in Rust | surrealdb (crates.io) |
| PYSEC-2020-142 | `tink` < 1.5.0 | the Java version of Tink | com.google.crypto.tink:tink (Maven) |
| PYSEC-2024-235 | `langchain-exa` < 0.1.0 | langchain's RecursiveUrlLoader | langchain (PyPI) |
| PYSEC-2017-152 | `instack` <= 7.0.2 | instack-undercloud, a separate package | instack-undercloud (PyPI) |
| PYSEC-2024-328 | `torch-npu` < 2.2.0 | PyTorch itself, not this plugin | torch (PyPI) |
| PYSEC-2016-41, PYSEC-2016-40 | `tryton` < 3.2.17 | trytond, the Tryton server | trytond (PyPI) |

The records for `selenium`, `avro`, `black`, `dask`, `langgraph`, `apache-airflow` and `couchbase` were
reported to PyPI's database in
[pypa/advisory-database#463](https://github.com/pypa/advisory-database/pull/463).

apache-airflow 1.10 did include the Sqoop hook, so PYSEC-2023-314 is filtered from 2.0.0 on only.

## How each one was checked

GitHub's reviewed advisory for the same CVE names a different package. That alone is not enough,
since GitHub is sometimes the one that is wrong, so the published releases were read too:

- The code the advisory describes is in none of the releases read. For `selenium`, `avro` and
  `casdoor` that is every release the record flags; for the rest, at least 12 spread over the
  whole range, or all of them when there are fewer.
- When the right package is on PyPI, the same search does find the code there.

PyPI's database and GitHub's reviewed advisories name different packages for the same CVE in 100
entries (December 22, 2026):

- In 37, PyPI's record is wrong: the ones above.
- In 16, the record's range covers no release on PyPI, so nobody gets an alert from it.
- The other 47 were not shown to be a mistake of PyPI, so depquiet leaves those alerts alone. In
  some, GitHub is the one that names the wrong package or leaves one out (`pytorch-lightning`,
  `h2o`, `apache-airflow`, `openc3`). In most, one project is split into several packages and
  either name can be defended (`llama-index` and `llama-index-core`). A few could not be settled
  by reading the packages.

Run it again with:

```bash
python corrections/wrong_packages.py
```

It downloads the releases and searches them. It does not run them. For the records about a server
or an SDK in another language, the search is for that program's files (`.jar`, `.java`, `.go`).
