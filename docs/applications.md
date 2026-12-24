# PHP applications your lockfile does not name

A lockfile lists the packages a project installs. An advisory names a package. For a PHP application
the two often never meet, and a scanner that compares names reports nothing:

- **It is installed under another name.** A Magento shop locks `magento/product-community-edition`.
  Its advisories name `magento/community-edition`, the repository it is developed in. The versions are
  the same.
- **The project is the application.** Moodle's `composer.lock` lists what Moodle depends on, never
  Moodle. Its advisories name `moodle/moodle`.

Every scan looks these up by the name the advisories use:

```text
🔴 ACTION REQUIRED: 94 alerts
   • magento/product-community-edition  94 alerts  FIX: update to 2.4.7-p8 (15 list no fixed release)
     CVE-2024-34102, CVE-2026-75650, CVE-2025-54236, CVE-2026-48356 and 90 more

Magento Open Source 2.4.7: 100 alerts under the name its advisories use, magento/community-edition.
Your lockfile has magento/product-community-edition, the same release under another name, so a scanner
that looks that one up in GitHub's or OSV.dev's data misses them.
```

Two of those four were used in mass attacks on shops: CVE-2024-34102 (CosmicSting) and CVE-2025-54236
([SessionReaper](https://sansec.io/research/sessionreaper)).

## How many advisories

Of the 6,580 advisories on Packagist packages that GitHub has reviewed (December 22, 2026):

| | Advisories | Critical | High |
|---|---|---|---|
| Name only applications (Composer's `"type": "project"`) | 2,744 (41.7%) | 274 | 737 |
| The same, without the applications found installed in some public lockfile | 1,652 (25.1%) | 211 | 463 |

So about one in four PHP advisories names something no lockfile is expected to hold. The second row
leaves out 24 of the 140 applications, because at least one of the 337 public lockfiles read has them
(up to 20 for each name, from GitHub's code search, which does not index the largest files). Some of the
24 are libraries marked as projects by mistake, like `codeigniter4/framework`.

What OSV.dev answers for the same release under each name:

| Release | By the locked name | By the name in its advisories |
|---|---|---|
| Magento Open Source 2.4.7 | 0 | 100 (7 critical) |
| Magento Open Source 2.4.6-p10 | 0 | 19 (4 critical) |
| Concrete CMS 9.3.3 (`concrete5/core`) | 0 | 61 (1 critical) |
| Mautic 5.2.2 (`mautic/core-lib`) | 0 | 17 (3 critical) |

And for applications whose own lockfile never lists them: Moodle 4.3.1 has 77, Grav 1.7.45 has 67,
Snipe-IT 7.0.10 has 47, phpMyFAQ 4.0.0 has 36, MantisBT 2.26.1 and Admidio 4.3.5 have 34, LibreNMS
24.10.1 has 29 and Kimai 2.15.0 has 27.

## How depquiet knows the application

1. **By the locked package**: Magento Open Source, Adobe Commerce (built on it, with the same version
   numbers), Concrete CMS, Mautic, October CMS and Winter CMS.
2. **By the release tag of a clone**: 151 addresses of the repositories these advisories are about. It
   reads `git remote` and the tag of the commit. A project of your own that started from one of them has
   its own repository, so its tags are not read.
3. **By the file it writes its version in**: Admidio, baserCMS, BookStack, Concrete CMS, Dolibarr,
   Firefly III, Froxlor, Grav, Joomla, LibreNMS, Magento Open Source, MantisBT, Mautic, MediaWiki,
   Microweber, Moodle, phpBB, phpMyAdmin, phpMyFAQ, PrestaShop and Snipe-IT. No lockfile is needed.

Between them they cover the applications of 2,743 of the 2,744 advisories. OSV.dev is asked for the
public name of the application and its version, nothing else. In a clone with no release tag and no
version file, the report says that the application was not checked.

`--json` lists what was checked under `applications`, and each alert has `application` and
`advisory_name`. `--from-sbom` finds the first group too. If you give depquiet another scanner's report,
it only reminds you that the report may leave these out.

An advisory that also names a package you lock is left to that name, whose range may say that your
release is not affected.

## What it does not tell you

- **Whether you applied a separate patch.** Adobe publishes some that do not change the version number.
  Even Magento 2.4.9, the newest release, has two critical alerts that list no fixed release
  (CVE-2026-75650 and CVE-2026-48356).
- **That no alert means no vulnerability.** GitHub has 28 advisories for MediaWiki, none since October
  2023, and 8 for Joomla. The report says so for these two. For any application, follow its own
  security announcements.
- **Anything about its extensions**: Magento modules, Moodle plugins, Joomla components.
- **The exact release, when the application does not write it.** In 577 releases read across the 21
  version files, 516 gave the right version, 49 gave none (old formats) and 12 gave another one: the
  application had not changed its own file. Six of those were LibreNMS, and the report warns about it.

## Others who saw it

Magento's case was known before this:

- A request to GitHub in February 2025
  ([#5245](https://github.com/github/advisory-database/issues/5245)) ended with a second name in 162 of
  the 362 advisories: `magento/project-community-edition`. That is the template a shop starts from. No
  lockfile lists it, and no range for it goes past 2.0.2, from 2016. Four advisories have the name shops
  do lock, `magento/product-community-edition`, all for bugs of 2019.
- [gtstudio/magento-security-audit](https://packagist.org/packages/gtstudio/magento-security-audit)
  compares a shop with Adobe's list of releases, because `composer audit` does not cover it.
- [AppThreat's vulnerability-db](https://github.com/AppThreat/vulnerability-db/issues/349) got a report of
  the same gap on December 22, 2026, and closed it as completed that day.

The FriendsOfPHP database, which `composer audit` also reads, has 133 entries under the locked name: all
but one are from 2019 or before, and the other is CosmicSting. We found no count for the rest of PHP.

## How it is checked

[`corrections/applications.py`](../corrections/applications.py) builds the list of repositories from
Packagist's metadata and counts the advisories. Every week,
[a workflow](../.github/workflows/applications.yml) reads each version file at the application's newest
releases and compares the releases of each pair of names. It fails when one no longer matches.

```bash
git clone --depth 1 https://github.com/github/advisory-database
python corrections/applications.py study advisory-database
python corrections/applications.py check --history
```
