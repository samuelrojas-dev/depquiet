# Check an advisory (`depquiet advisory`)

You publish a security advisory with a version range. Will the people on a vulnerable version be
alerted? This command answers that from what the package registry really publishes. It is meant
for maintainers and advisory editors, before or after publishing.

```bash
depquiet advisory GHSA-w23q-4hw3-2pp6     # any OSV.dev ID: GHSA-, GO-, PYSEC-, RUSTSEC-
depquiet advisory draft.json              # an OSV file you are still writing
depquiet advisory GHSA-... --json         # for scripts
```

```
GHSA-w23q-4hw3-2pp6 Minio vulnerable to Privilege Escalation on Windows via Path separator manipulation

  Go github.com/minio/minio: < 0.0.0-202303200735
    ✗ fixed 0.0.0-202303200735 is a date with no commit. Go orders it before every real version
      that starts the same way, so it flags none of them.
    ✗ No version Go can install is in this range. Go's newest version of this module is
      v0.0.0-20260212201848-7aac2a2c5b7c.
```

Run on December 24, 2026. [The correction](https://github.com/github/advisory-database/pull/13108) is
waiting at GitHub. The one for `GHSA-2pxw-r47w-4p8c`, the same mistake in an advisory about a bug used in
real attacks, was merged on December 23, and OSV.dev has reported it since then.

## What it reports

| Code | Meaning |
| --- | --- |
| `no-such-package` | The registry has no package with that name: a typo, or another ecosystem's name |
| `matches-nothing` | No published version is in the range. For Go it also tries the commits a module can be installed at, and names the `/vN` module that does have those versions |
| `fix-not-published` | The version named as fixed is not in the registry, so nobody can update to it from there |
| `date-without-commit` | A Go bound such as `0.0.0-20230621`, which Go orders before every real commit version |
| `wrong-go-version` | A Go bound whose commit has another version: after tag `v1.9.1` a commit is `v1.9.2-0.DATE-COMMIT`, never `v0.0.0-DATE-COMMIT` |
| `end-lost` | GitHub ends the range ("below 4.0.0, no patched version") but its OSV record has no end, so OSV.dev flags every later release, the fixed ones included |
| `fix-still-flagged` | The version named as fixed is inside another range of the same advisory |

It also says what the range does with every published version:

```
GHSA-q9hv-hpm4-hj6x CIRCL has an incorrect calculation in secp384r1 CombinedMult

  Go github.com/cloudflare/circl: < 1.6.3
    Published versions: 18 affected, 3 not affected, 0 unknown.
    Affected: 1.0.0 to 1.6.2.
    The newest version, 1.6.5, is not flagged.
```

A version is unknown when its number cannot be put in order, or when the range has a bound that is no
real version (`date-without-commit`, `wrong-go-version`): then nothing says that the others are safe.
When the range starts late, it also names the newest version it leaves out below it.

Exit code: `0` nothing wrong, `1` a problem was found, `2` something could not be checked.

### Ranges that lost their end

When a GitHub advisory has a range with no patched version, such as Nuxt's `>= 3.0.0, < 4.0.0`, its
OSV record says only `introduced: 3.0.0` and keeps `< 4.0.0` in a field that OSV tools do not read.
On December 22, 2026, OSV.dev flagged the newest release of 40 packages for this reason, in 46
reviewed advisories; 32 more packages with such a range could not be read. The Nuxt ones were
[already reported](https://github.com/github/advisory-database/issues/11970) by someone else.
Writing the end as the last affected version (`<= 3.21.11`) keeps it in the record. OSV also has an
event for this, `limit`, which ends a range without naming a fix; depquiet reads it.

A depquiet scan that uses OSV.dev reads GitHub's end: the alert is filtered with that reason, and
stays if any other record of the same CVE flags the version.

## What it does not tell you

- **Whether a version is vulnerable.** It compares version numbers. "Leaves out 2.0.0 and older" is
  a question for whoever knows the code. `depquiet --range-check` compares the code itself.
- **That a problem is always a mistake.** An advisory for a product nobody installs from a registry
  can name versions the registry never had, and a scanner that reads a program's own version
  can still match them. Paid long-term releases are not in the public registry either.
- **npm, PyPI, crates.io, RubyGems, Go, Packagist and Maven Central only.** Anything else, and any
  registry that did not answer, is shown as "not checked", never as fine. Many Maven packages
  (Jenkins plugins, for example) are not on Maven Central.

[OSV's own linter](https://github.com/ossf/osv-schema/tree/main/tools/osv-linter) checks the format
of a record and that its package and versions exist. When this was written it skipped Go commit
versions and did not check whether a range matches anything. The two are worth running together.

## How far to trust it

On December 22, 2026, its answer was compared with OSV.dev's for 7,136 package versions, from a
random sample of 800 reviewed GitHub advisories about one ecosystem (120 each for npm, PyPI,
RubyGems, Packagist, crates.io and Go, 80 for Maven). They differed in 2, both the same case: for a Packagist range
ending at `3.0`, this command counts `3.0.0` as `3.0`, as Composer does, and OSV.dev does not.
Earlier samples found real errors in this command's version order (npm's `2.2.7-patch.1`,
RubyGems' `7.0.0-rc3`, Maven's `2.9.0.pr1`, Cargo's `111.28.2+1.1.1w`). Those were fixed first, and
the final sample was drawn afterwards. 37 of the 80 Maven advisories could not be fully
read: the package was not on Maven Central, or it limited the number of requests.
