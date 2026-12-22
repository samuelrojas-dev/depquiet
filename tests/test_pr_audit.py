import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "corrections"))

import pr_audit


def entry(*events, name="signalk-server"):
    return {
        "package": {"ecosystem": "npm", "name": name},
        "ranges": [{"type": "ECOSYSTEM", "events": [dict([e]) for e in events]}],
    }


NEW = entry(("introduced", "0"), ("fixed", "2.19.0-beta.5"))
OLD = entry(("introduced", "0"), ("fixed", "2.9.0"))
RECORD = {
    "id": "GHSA-test",
    "status": "open",
    "path": "x.json",
    "correction": pr_audit.PULL + "1",
    "affected": [NEW],
}


def test_a_pull_request_that_matches_is_not_reported():
    assert pr_audit.audit([RECORD], lambda n, p: {"affected": [NEW]}) == []


def test_the_old_range_left_next_to_the_new_one_is_reported():
    (found,) = pr_audit.audit([RECORD], lambda n, p: {"affected": [OLD, NEW]})
    assert found["only_in_pr"] == pr_audit.rows([OLD])
    assert found["only_in_record"] == []


def test_a_repeated_row_is_reported():
    (found,) = pr_audit.audit([RECORD], lambda n, p: {"affected": [NEW, NEW]})
    assert found["only_in_pr"] == pr_audit.rows([NEW])


def test_an_unreadable_pull_request_is_reported_not_skipped():
    assert pr_audit.audit([RECORD], lambda n, p: None) == [
        {"id": "GHSA-test", "pr": "1", "unread": True}
    ]


def test_merged_corrections_are_not_read():
    def read(n, p):
        raise AssertionError("read a merged correction")

    assert pr_audit.audit([{**RECORD, "status": "merged"}], read) == []
