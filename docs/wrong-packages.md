# Advisories that name the wrong package

Some records in PyPI's advisory database are about another product with a similar name.
PYSEC-2022-43167 names `selenium`, the Python bindings, but the bug is in Selenium Server (Grid), a
Java program that is not in the package. pip-audit still reports it for every selenium 3.x, and
the way to close the alert is an upgrade that has nothing to do with the bug.

depquiet knows 14 of these records. It filters the alert and says what the advisory is really about:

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

The records for `selenium`, `avro`, `black`, `dask`, `langgraph`, `apache-airflow` and `couchbase` were
reported to PyPI's database in
[pypa/advisory-database#463](https://github.com/pypa/advisory-database/pull/463).

apache-airflow 1.10 did include the Sqoop hook, so PYSEC-2023-314 is filtered from 2.0.0 on only.

## How each one was checked

GitHub's reviewed advisory for the same CVE names a different package. That alone is not enough,
since GitHub is sometimes the one that is wrong, so the published releases were read too:

- The code the advisory describes is in none of the releases read. For `selenium`, `avro` and
  `casdoor` that is every release the record flags; for the rest, 12 spread over the whole range.
- When the right package is on PyPI, the same search does find the code there.

Run it again with:

```bash
python corrections/wrong_packages.py
```

It downloads the releases and searches them. It does not run them. For the records about a server
or an SDK in another language, the search is for that program's files (`.jar`, `.java`, `.go`).
