# Vulnerable releases that advisories leave out

Every Python scanner (pip-audit, Dependabot, anything reading OSV.dev or GitHub's advisory
database) decides "affected or not" from an advisory's version range. This study checks those
ranges against the code: the fix commit each advisory links, and the code of each release.
It is what `depquiet --range-check` does for one environment, run on every advisory. All
numbers are from December 3, 2026.

## Result

**At least 6,049 public repositories on GitHub lock a release that still has the vulnerable
code, and that every scanner reports clean.** Each was counted only after its file was fetched
and read (`reach.py`).

| Package | Advisory | What is wrong with the range | Releases left out | Repositories |
|:--|:--|:--|:--|--:|
| transformers | [GHSA-x9r9-c232-4q39](https://github.com/advisories/GHSA-x9r9-c232-4q39) (high) | ends at 5.8.1, no patched release named; the fix shipped in 5.17.0 | 5.9.0 to 5.16.1 | 2,138 |
| Django | [GHSA-vrcr-9hj9-jcg6](https://github.com/advisories/GHSA-vrcr-9hj9-jcg6) (moderate) | lists 4.2, 5.1 and 5.2; 5.0 was out of support | 5.0 to 5.0.14 | 1,919 |
| streamlit | [GHSA-vqwp-45wm-r9r5](https://github.com/advisories/GHSA-vqwp-45wm-r9r5) (low) | says fixed in 1.53.1; one of its two fixes (the palette one) shipped in 1.59.0 | 1.53.1 to 1.58.0 | 1,398 |
| nltk | [GHSA-9r6g-266r-89x4](https://github.com/advisories/GHSA-9r6g-266r-89x4) | says fixed in 3.9.4; the fix shipped in 3.10.3 | 3.9.4 to 3.10.2 | 610 |
| lightrag-hku | [GHSA-v9w6-9hq9-33ch](https://github.com/advisories/GHSA-v9w6-9hq9-33ch) (moderate) | says fixed in 1.3.8; the fix shipped in 1.4.0 | 1.3.8, 1.3.9 | 7 |

One repository can count under more than one package. The count is a floor: GitHub's code
search returned more than 100 files for 75 of the 120 queries, and only the first 100 of each
were read. GitHub's own (unread) totals are far higher, around 21,700 files for transformers
alone; they are in `reach_results.json` and are not used above.

Whether a project is exposed depends on how it uses the package: the transformers bug needs
text generation with a model from a Hub repository the project does not control, and the nltk
one needs its Stanford wrappers. The point is that no scanner lets anyone ask.

### Who can actually reach the bug

A wrong range says nothing about exposure, so the 2,138 repositories on a left-out
transformers release were read one by one ([`reach_code.py`](reach_code.py), December 9, 2026):
their Python files, notebooks and lockfile at the default branch. The bug is a file write
before the consent check in `load_custom_generate()`, and the only call that reaches it without
the user's consent is `generate(custom_generate="org/repo")`.

| Level | Repositories |
|:--|--:|
| Found by the lockfile search | 2,138 |
| Still lock an affected release at the default branch | 2,123 |
| Import transformers | 1,432 |
| Call `.generate(` (a broad proxy) | 816 |
| Pass `custom_generate` | 1 |
| Reach the bug, after reading that one | **0** |

The one match lists `custom_generate` among the `generate()` arguments it refuses. So for this
advisory the wrong range is real, and for what their code shows, none of these projects is
exposed. That is the honest answer a scanner should give, and none can: they only see the
version. Code outside the default branch, code built at run time, and private forks are not
covered, and six repositories could not be cloned.

The same funnel for Django's [GHSA-vrcr-9hj9-jcg6](https://github.com/advisories/GHSA-vrcr-9hj9-jcg6),
which leaves out the 5.0 line. The bug is quadratic text extraction in the XML serializer, and
only the XML `Deserializer` reaches it, so the call is deserializing the "xml" format with input
from someone else (`loaddata` with an XML fixture also reaches it, but a fixture is the
project's own file):

| Level | Repositories |
|:--|--:|
| Found by the lockfile search | 1,919 |
| Still lock an affected release at the default branch | 1,912 |
| Import django | 1,857 |
| Deserialize with Django's serializers | 6 |
| Deserialize XML | **0** |

The six were read by hand: they deserialize JSON or Python objects, and one helper that takes
a format argument defaults to JSON and is never called. Four repositories could not be cloned.
And for nltk's [GHSA-9r6g-266r-89x4](https://github.com/advisories/GHSA-9r6g-266r-89x4): five
Stanford wrappers run the JAR at the path they are given without checking it, so the call is
creating one of them with a JAR path someone else controls.

| Level | Repositories |
|:--|--:|
| Found by the lockfile search | 610 |
| Still lock an affected release at the default branch | 605 |
| Import nltk | 247 |
| Use the Stanford wrappers | 18 |
| Create a Stanford tagger or parser | 1 |
| With a JAR path from someone else, after reading it | **0** |

The one repository builds the JAR path from a fixed folder it ships. Three repositories could
not be cloned.

The results come from [`reach_code.py`](reach_code.py) (`--package transformers|django|nltk`),
the counts are in `reach_code_<package>.json`. Streamlit's advisory is not counted: its bug is
a hash collision between cached arguments, and no single call pins it down well enough to
count honestly.

The first project to act on it: [pydantic-ai #16123](https://github.com/pydantic/pydantic-ai/pull/16123)
moved its lock from transformers 5.13.1 to 5.17.0 after [#16108](https://github.com/pydantic/pydantic-ai/issues/16108).

## Corrections proposed

Every advisory confirmed here, in this table, in *Beyond PyPI* and in *Back to 2020* below, now
has a proposed correction in [github/advisory-database](https://github.com/github/advisory-database):
67 in all (the last 21, on December 12 and 13, are advisories that name no fixed release). Nine were confirmed on
their pull request by a maintainer of the package. GitHub merged three on December 7, 2026
(wasmtime, ammonia, and AVideo's GHSA-fj74-qxj7-r3vc) and two on December 8 (pebble, and
AVideo's GHSA-pv87-r9qf-x56p), Fastify's reply-from on December 9, and skipper and AVideo's
GHSA-6vrj-ph27-qfp3 on December 10. Six were withdrawn because the releases they add were never
published on the registry: nukeviet's two and dolibarr's (Packagist, December 10; GitHub closed
the first, rightly) and gogs' three (Go proxy, December 11); see *A mistake in the Packagist
part* below. The other 54 are open as of December 13, and until GitHub accepts them their
ranges, and the scanners that read them, stay as they are.

| Advisory | Package | Pull request |
|:--|:--|:--|
| GHSA-x9r9-c232-4q39 | transformers | [#12228](https://github.com/github/advisory-database/pull/12228) |
| GHSA-vrcr-9hj9-jcg6 | Django | [#12230](https://github.com/github/advisory-database/pull/12230) |
| GHSA-vqwp-45wm-r9r5 | streamlit | [#12229](https://github.com/github/advisory-database/pull/12229) |
| GHSA-9r6g-266r-89x4 | nltk | [#10796](https://github.com/github/advisory-database/pull/10796) (opened by someone else in October) |
| GHSA-v9w6-9hq9-33ch | lightrag-hku | [#12225](https://github.com/github/advisory-database/pull/12225) |
| GHSA-qpv2-rwc8-c993 | netmaker | [#12239](https://github.com/github/advisory-database/pull/12239) |
| GHSA-2hp7-65r3-wv54 | nornicdb | [#12240](https://github.com/github/advisory-database/pull/12240) |
| GHSA-f9g8-6ppc-pqq4 | kyverno | [#12241](https://github.com/github/advisory-database/pull/12241) |
| GHSA-8qqm-fp2q-v734 | skipper | [#12242](https://github.com/github/advisory-database/pull/12242), confirmed by its maintainer (the code fix shipped in 0.27.35), **merged December 10** |
| GHSA-7p36-fq2r-4h7r | pimcore | [#12243](https://github.com/github/advisory-database/pull/12243) |
| GHSA-64rr-pp78-62ww | nukeviet | [#12244](https://github.com/github/advisory-database/pull/12244), confirmed by its maintainer (who asks for >= 4.0.0, < 4.5.08: 2.x and 3.x are end of life), **closed without merging December 10** |
| GHSA-vgjm-2cpf-4g7c | gogs | [#12245](https://github.com/github/advisory-database/pull/12245), **withdrawn December 11** (not on the Go proxy) |
| GHSA-vgvf-m4fw-938j | gogs | [#12246](https://github.com/github/advisory-database/pull/12246), **withdrawn December 11** (not on the Go proxy) |
| GHSA-x9p5-w45c-7ffc | gogs | [#12247](https://github.com/github/advisory-database/pull/12247), **withdrawn December 11** (not on the Go proxy) |
| GHSA-4685-2x5r-65pj | pebble | [#12248](https://github.com/github/advisory-database/pull/12248), confirmed by its maintainer, **merged December 8** |
| GHSA-243v-98vx-264h | wasmtime | [#12249](https://github.com/github/advisory-database/pull/12249), approved by its maintainer, **merged December 7** |
| GHSA-7fg5-vc77-69fp | dolibarr | [#12250](https://github.com/github/advisory-database/pull/12250), **withdrawn December 10** (not on Packagist) |
| GHSA-m6mh-2hw2-555x | ammonia | [#12251](https://github.com/github/advisory-database/pull/12251), approved by its maintainer ("4.1.0 was vulnerable"), **merged December 7** |
| GHSA-pv87-r9qf-x56p | AVideo | [#12260](https://github.com/github/advisory-database/pull/12260), approved by its maintainer, who also fixed the repository advisory (< 24.0), **merged December 8** |
| GHSA-fj74-qxj7-r3vc | AVideo | [#12261](https://github.com/github/advisory-database/pull/12261), approved by its maintainer, who also fixed the repository advisory (< 29.0), **merged December 7** |
| GHSA-fwj4-6wgp-mpxm | katello | [#12262](https://github.com/github/advisory-database/pull/12262) |
| GHSA-9m6g-wc8r-q59c | scim-patch | [#12409](https://github.com/github/advisory-database/pull/12409) |
| GHSA-v2v2-hph8-q5xp | @fastify/reply-from | [#12410](https://github.com/github/advisory-database/pull/12410), approved by its maintainer, **merged December 9** |
| GHSA-gx9m-whjm-85jf | dompurify | [#12411](https://github.com/github/advisory-database/pull/12411) |
| GHSA-3w96-p6vh-c298 | pimcore | [#12426](https://github.com/github/advisory-database/pull/12426) |
| GHSA-926x-3r5x-gfhw | langchain-core | [#12427](https://github.com/github/advisory-database/pull/12427) |
| GHSA-fgxv-gw55-r5fq | go-zero | [#12428](https://github.com/github/advisory-database/pull/12428) |
| GHSA-wcx9-ccpj-hx3c | coder | [#12429](https://github.com/github/advisory-database/pull/12429) |
| GHSA-ccw8-7688-vqx4 | consul | [#12430](https://github.com/github/advisory-database/pull/12430) |
| GHSA-gwpx-q2h9-wxgx | elgg | [#12431](https://github.com/github/advisory-database/pull/12431) |
| GHSA-5ph6-qq5x-7jwc | contour | [#12435](https://github.com/github/advisory-database/pull/12435) |
| GHSA-93pj-4p65-qmr9 | moodle | [#12436](https://github.com/github/advisory-database/pull/12436) |
| GHSA-m434-m5pv-p35w | moodle | [#12437](https://github.com/github/advisory-database/pull/12437) |
| GHSA-xpfv-89vg-r562 | moodle | [#12438](https://github.com/github/advisory-database/pull/12438) |
| GHSA-r4xr-m393-778m | moodle | [#12439](https://github.com/github/advisory-database/pull/12439) |
| GHSA-6c4r-fmh3-7rh8 | vllm | [#12440](https://github.com/github/advisory-database/pull/12440) |
| GHSA-83c3-qx27-2rwr | symfony | [#12441](https://github.com/github/advisory-database/pull/12441) |
| GHSA-wpg8-mf6h-gm92 | apache-airflow | [#12467](https://github.com/github/advisory-database/pull/12467) |
| GHSA-6x3j-x9rp-whxp | showdoc | [#12468](https://github.com/github/advisory-database/pull/12468) |
| GHSA-cjw5-f2x5-r4q5 | tastyigniter | [#12469](https://github.com/github/advisory-database/pull/12469) |
| GHSA-x45f-j34v-75xm | nukeviet | [#12470](https://github.com/github/advisory-database/pull/12470), **withdrawn December 10** (not on Packagist) |
| GHSA-6vrj-ph27-qfp3 | avideo | [#12471](https://github.com/github/advisory-database/pull/12471), approved by its maintainer, **merged December 10** |
| GHSA-v6w3-2prq-h95f | org.glassfish:jakarta.el (Maven) | [#12479](https://github.com/github/advisory-database/pull/12479) |
| GHSA-c8j6-gqq8-4prj | org.opencms:opencms-core (Maven) | [#12480](https://github.com/github/advisory-database/pull/12480) |
| GHSA-v7hg-77v9-2445 | dolphinscheduler-master (Maven) | [#12481](https://github.com/github/advisory-database/pull/12481) |
| GHSA-ff77-26x5-69cr | tomcat-catalina, tomcat-embed-core (Maven) | [#12507](https://github.com/github/advisory-database/pull/12507) |
| GHSA-6hc9-cf8x-hf83 | quarkus-oidc (Maven) | [#12524](https://github.com/github/advisory-database/pull/12524) |
| GHSA-9q62-r72g-pvv7, GHSA-c74c-p4p7-r8q5, GHSA-r8g9-w4f3-9crm, GHSA-pf3p-v9xp-mrvf, GHSA-ggwq-vrgp-6gv4 | lmdb | [#12582](https://github.com/github/advisory-database/pull/12582) to [#12586](https://github.com/github/advisory-database/pull/12586) |
| GHSA-h7wm-ph43-c39p | scrapy | [#12587](https://github.com/github/advisory-database/pull/12587) |
| GHSA-7g5w-pq96-8c5w | flash-attn | [#12588](https://github.com/github/advisory-database/pull/12588) |
| GHSA-cpcw-9h9m-wqw9 | clearml | [#12589](https://github.com/github/advisory-database/pull/12589) |
| GHSA-36m8-w8qf-g76p, GHSA-gwv6-pq6m-p3rq, GHSA-qwrp-wghp-94q2 | sglang | [#12614](https://github.com/github/advisory-database/pull/12614) to [#12616](https://github.com/github/advisory-database/pull/12616) |
| GHSA-fjm6-8xp2-4fwc | boltz | [#12619](https://github.com/github/advisory-database/pull/12619) |
| GHSA-p5rh-vmhp-gvcw, GHSA-mrxx-39g5-ph77, GHSA-95mq-xwj4-r47p, GHSA-vvf7-6rmr-m29q, GHSA-x92x-px7w-4gx4 | github.com/hypermodeinc/dgraph/v24 (Go) | [#12620](https://github.com/github/advisory-database/pull/12620) to [#12624](https://github.com/github/advisory-database/pull/12624) |
| GHSA-q9r5-6hrr-9ph7 | smolagents | [#12617](https://github.com/github/advisory-database/pull/12617) |
| GHSA-gx77-xgc2-4888 | ray | [#12618](https://github.com/github/advisory-database/pull/12618) |
| GHSA-f4hp-rmr7-r7v8 | torch | [#12607](https://github.com/github/advisory-database/pull/12607) |
| GHSA-9r5m-9576-7f6x | liquidjs (npm) | [#12608](https://github.com/github/advisory-database/pull/12608) |
| GHSA-xjvp-7243-rg9h | github.com/charmbracelet/wish (Go) | [#12594](https://github.com/github/advisory-database/pull/12594) |
| GHSA-h86x-mv66-gr5q | locutus (npm) | [#12593](https://github.com/github/advisory-database/pull/12593) |
| GHSA-v9wr-8wrm-h6p7, GHSA-cgxv-795x-3vqr, GHSA-4mrc-w7jh-hx4j | mage-ai | [#12590](https://github.com/github/advisory-database/pull/12590) to [#12592](https://github.com/github/advisory-database/pull/12592) |

An earlier correction for transformers (#10502) was closed by its author without review.

New advisories get the same check every week: the `advisory watch` workflow
([`watch.py`](watch.py)) runs it on the PyPI advisories published in the last 30 days and lists
what it finds for checking by hand. On the 1,182 published in the 160 days to December 3, it
found transformers and nltk and nothing else.

## Advisories that name no fixed release

When an advisory is published before a fix exists, GitHub writes its range as "affected up to
the latest release" (`last_affected`) and names no fixed release. Every scanner then reports
each later release clean, whether or not it has the fix. On December 12, 2026, 5,823 reviewed
advisories had such a range; 757 are PyPI ones, and for 465 of those the package has published
releases since the advisory came out.

For each of the 465, the project's git history was searched for commits naming the advisory's
GHSA or CVE id, and the first release tag holding them taken as the real fix. 58 had such a
commit; for 29 the fix landed later than the release right after the range. Each was then read
on the code, as above: the lines the fix adds are in the fixed release and absent from the
releases the range leaves out. 11 passed and were checked by hand against the commit and the
project's own release notes; the other 18 (salt, langflow, cinder and others) were unclear and
are not counted.

| Package | Advisories | Releases every scanner reports clean | Fixed in | Evidence |
|:--|--:|:--|:--|:--|
| lmdb | 5 (CVE-2019-16224 to 16228) | 0.98 to 2.0.0 (18 releases, 2019 to 2026) | 2.1.0 | its 2.1.0 ChangeLog, "Security release", lists all five |
| scrapy | 1 (CVE-2017-14158) | 2.16.0 to 2.19.0 | 2.20.0 | the 2.20.0 release notes name the CVE and link the advisory |
| flash-attn | 1 (CVE-2026-31253) | 2.8.3.post1 | 2.8.3.post2 | the backport commit names the CVE |
| clearml | 1 (CVE-2024-24590) | 1.14.2 | 1.14.3 | 1.14.2 came out two days before the fix |
| mage-ai | 3 (CVE-2024-45188 to 45190) | 0.9.74 to 0.9.76 | 0.9.77 | the fix commit names all three |

The search finds only fixes whose commit names the id, and 388 of the 465 had none, so this is a
floor. Corrections were sent on December 12 (#12582 to #12592).

The same search on npm: 1,081 such advisories, 269 with releases since. 15 had a commit naming
the id, and 2 passed the code check. Each was then read in the tarball npm actually serves,
since a git tag need not match what was published. maildev was dropped: its 2.2.0 tarball has
the fix although the git tag does not. locutus was confirmed: its 2.0.12 tarball still has the
vulnerable `escapeshellarg` of [GHSA-h86x-mv66-gr5q](https://github.com/advisories/GHSA-h86x-mv66-gr5q)
(critical), fixed in 2.0.13 (#12593). The 11 PyPI ones were checked the same way afterwards, in the
sdists and wheels PyPI serves: each fix is missing from every left-out release checked and present
in the fixed one.

Then the other registries, on December 13: crates.io (73 advisories with releases since),
Packagist (618), Go (214), Maven (673) and RubyGems (11). 7 candidates came out and 1 held.
Four async-http-client advisories and contao's were false candidates of the method itself: it
read each range alone, and those advisories carry a second range that already covers the
releases. Hazelcast's and gitoxide's "fix commits" only mention the id, and silverstripe's 3.x
line was never shown to be affected. The one that held is wish
([GHSA-xjvp-7243-rg9h](https://github.com/advisories/GHSA-xjvp-7243-rg9h), critical): the
github.com/charmbracelet/wish module ends at 1.4.7, but v1.4.8 (November 30, 2026) is 1.4.7 plus a
docs-only commit, without the SCP path traversal fix, which only charm.land/wish/v2 has (#12594).
Every correction above was also checked against all of its advisory's ranges.

The leads `--open-ranges` gave on 10 large organizations came next (44 advisories behind 227
leads). None had a commit naming the advisory, so the search used the fix links in the
advisories themselves: 8 of the 29 moderate or worse had one. Two held. torch's
[GHSA-f4hp-rmr7-r7v8](https://github.com/advisories/GHSA-f4hp-rmr7-r7v8) ends at 2.6.0, but the
check its fix adds to `PackedSequence.cpp` is absent at the v2.7.0, v2.8.0 and v2.9.1 tags and
first present at v2.10.0 (#12607). liquidjs's
[GHSA-9r5m-9576-7f6x](https://github.com/advisories/GHSA-9r5m-9576-7f6x) (high) ends at 10.24.0,
but the 10.25.0 tarball on npm still has the vulnerable limiter in all six builds; fixed in
10.25.1 (#12608). Astro's link showed the fix already in the last release the range names, and
mistune's in the next one: both advisories are right.

The leads without a fix link were read one by one, critical first. sglang's three critical
advisories (CVE-2026-7301, 7302 and 7304, published in May 2026 with no patch; CERT/CC
VU#777338 says the maintainers did not respond) all end at 0.5.12. Read in the wheels PyPI
serves: the upload path traversal (7302) is fixed in 0.5.22, so 0.5.12.post1 to 0.5.21 are left
out; the two remote code execution sinks, `dill.loads` in the custom logit processor (7304) and
`pickle.loads` on the multimodal scheduler's ROUTER socket (7301), are still in 1.0.0 (December 1,
2026), the latest release. Every scanner reports sglang after 0.5.12 clean (#12614 to #12616).

Two more critical ones held. smolagents's
[GHSA-q9r5-6hrr-9ph7](https://github.com/advisories/GHSA-q9r5-6hrr-9ph7) ends at 1.23.0, but the
1.24.0 wheel still unpickles remote executor output (four `pickle.loads` calls, as in 1.23.0);
the fix shipped in 1.25.0 (#12617). Ray's
[GHSA-gx77-xgc2-4888](https://github.com/advisories/GHSA-gx77-xgc2-4888), an insecure default
the vendor said it would change, ends at 2.52.0; token auth stayed off by default
(`AUTH_MODE "disabled"`) at every tag through 2.60.1 and became the default in 2.61.0 (#12618).
Read and dropped: mlflow's GHSA-7qhf-v65m-g5f3 (the fix is in 3.10.0, inside the range), vLLM's
GHSA-pgr7-mhp5-fgjp (disputed by the maintainers) and GHSA-98f3-hwg4-4rf7 (its fix pull request
was closed unmerged, so there is nothing to check against).

Of the high ones, boltz's [GHSA-fjm6-8xp2-4fwc](https://github.com/advisories/GHSA-fjm6-8xp2-4fwc)
held: `boltz/data/mol.py` is byte-identical in the 2.0.0 and 2.2.1 wheels, the `pickle.load` the
advisory links included, and 2.2.1 is the latest; it already existed when the advisory came out
(#12619). hickory-proto's was dropped (the vulnerable handle left the crate in 0.26.0), so were
pytorch-lightning's two and mem0's and llm's: a mapping that does not fit the package, a
behaviour that depends on the installed torch, or a feature that runs the code it is given by
design. mlflow's GHSA-g6pg-52vf-843h was left: its trace permission checks grew over several
releases and no single fixed release could be shown.

Five critical Dgraph advisories missed a module path, not a release. Dgraph's v24.1.x releases
declare `github.com/hypermodeinc/dgraph/v24` in their `go.mod`, and GitHub's database named no
advisory under that path, so a Go project on Dgraph 24 got nothing from it. The Go vulnerability
database had them. Each fix was checked in the tagged code: GHSA-p5rh-vmhp-gvcw is fixed in
24.1.6, GHSA-mrxx-39g5-ph77 in 24.1.8, and GHSA-95mq-xwj4-r47p, GHSA-vvf7-6rmr-m29q and
GHSA-x92x-px7w-4gx4 in 24.1.9 (#12620 to #12624, which add the path).

One record pointed the other way. PYSEC-2023-315 (CVE-2023-25617) is a flaw in SAP
BusinessObjects, but the PyPA database maps it to the PyPI package `sap-ai-sdk-base`, first
released in 2025, so pip-audit flags every version of it. A pull request to withdraw it is open
at [pypa/advisory-database#443](https://github.com/pypa/advisory-database/pull/443).

## Go advisories that name the wrong module path

The Dgraph corrections above were not about versions: the advisories named a module path Dgraph
24 is not published under. A scan of every GitHub-reviewed Go advisory on December 15, 2026 found
33 more that give a range of major 2 or later under the bare path (`github.com/foo/bar`, "fixed in
2.0.3") when that major exists only as `github.com/foo/bar/v2`, checked against the Go module
proxy and the `go.mod` each release declares. Go tools match by exact path, so Dependabot reports
those releases clean; for 6 of them the Go vulnerability database does not name the right module
either. OpenBao's advisories look the same and are right: its 2.0 to 2.6 tags still declared the
bare path, so they are installable only as its pseudo-versions. depquiet checks lockfiles against
the 33 on every scan; [docs/module-paths.md](../../docs/module-paths.md) has the rules and the
list.

## Beyond PyPI: Rust, Go, PHP and Ruby

The same check, run on December 4, 2026 by [`ecosystems.py`](ecosystems.py) on every
GitHub-reviewed advisory that links a fix commit: 799 for crates.io, 3,657 for Go, and
the 1,904 Packagist ones published since 2024. A release is read from the published
`.crate` for Rust and from the git tag for Go and Composer, where the tag is what gets
installed.

**16 more advisories leave out releases that lack their fix**, each checked by hand
against the release files and the date of the fix commit:

| Package | Ecosystem | Advisory | Severity | What is wrong with the range |
|:--|:--|:--|:--|:--|
| netmaker | Go | [GHSA-qpv2-rwc8-c993](https://github.com/advisories/GHSA-qpv2-rwc8-c993) | critical | says fixed in 1.5.0; the fix (February 24) is in 1.5.1, 1.5.0 came out February 11 |
| nornicdb | Go | [GHSA-2hp7-65r3-wv54](https://github.com/advisories/GHSA-2hp7-65r3-wv54) | critical | says fixed in `1.0.42-hotfix`, which semver orders before 1.0.42, so 1.0.42 (without the fix) counts as patched; first release with it: 1.0.43 |
| kyverno | Go | [GHSA-f9g8-6ppc-pqq4](https://github.com/advisories/GHSA-f9g8-6ppc-pqq4) | high | says fixed in 1.17.0; the fix (April 9) shipped in 1.17.2, and the report itself was tested on 1.17.1 |
| skipper | Go | [GHSA-8qqm-fp2q-v734](https://github.com/advisories/GHSA-8qqm-fp2q-v734) | high | says fixed in 0.27.26; 0.27.26 to 0.27.34 lack it, 0.27.35 has it |
| pimcore | PHP | [GHSA-7p36-fq2r-4h7r](https://github.com/advisories/GHSA-7p36-fq2r-4h7r) | high | ends at 12.3.8; 12.3.9 and 2026.1.0 to 2026.1.5 lack the fix (12.3.10, 2026.1.6 have it) |
| nukeviet | PHP | [GHSA-64rr-pp78-62ww](https://github.com/advisories/GHSA-64rr-pp78-62ww) | high | ends at 4.4.01; its text says fixed in 4.5.08, and 4.4.02 to 4.5.07 lack the fix. **None of those are on Packagist** (see below) |
| gogs | Go | [GHSA-vgjm-2cpf-4g7c](https://github.com/advisories/GHSA-vgjm-2cpf-4g7c), [GHSA-vgvf-m4fw-938j](https://github.com/advisories/GHSA-vgvf-m4fw-938j), [GHSA-x9p5-w45c-7ffc](https://github.com/advisories/GHSA-x9p5-w45c-7ffc) | high, moderate | end at 0.13.3; the text says fixed in 0.14.2, and 0.13.4 to 0.14.1 lack the fixes. **proxy.golang.org serves none of them** (see below) |
| pebble | Go | [GHSA-4685-2x5r-65pj](https://github.com/advisories/GHSA-4685-2x5r-65pj) | moderate | says fixed in 1.7.3; the fix is in 1.7.4 |
| wasmtime | Rust | [GHSA-243v-98vx-264h](https://github.com/advisories/GHSA-243v-98vx-264h) | moderate | its text names 41.0.4 as patched, but no range covers the 41 series: 41.0.0 to 41.0.3 lack the fix |
| dolibarr | PHP | [GHSA-7fg5-vc77-69fp](https://github.com/advisories/GHSA-7fg5-vc77-69fp) | low | ends at 15.0.3; its text says "up to 23.0.1", and 16.0.0 to 23.0.1 lack the fix. **None of those are on Packagist** (see below) |
| AVideo | PHP | [GHSA-pv87-r9qf-x56p](https://github.com/advisories/GHSA-pv87-r9qf-x56p) | critical | ends at 21.0.0; its text says fixed in version 23, which never came out: 22.0 lacks the fix, 24.0 has it |
| AVideo | PHP | [GHSA-fj74-qxj7-r3vc](https://github.com/advisories/GHSA-fj74-qxj7-r3vc) | high | says fixed in 26.0 (March 18); the fix commit is from March 24 and first shipped in 29.0 |
| katello | Ruby | [GHSA-fwj4-6wgp-mpxm](https://github.com/advisories/GHSA-fwj4-6wgp-mpxm) | moderate | one range, before 4.19.1 (a backport); 4.20.0 came out before the fix and lacks it, the 4.20 series is fixed in 4.20.1 |
| ammonia | Rust | [GHSA-m6mh-2hw2-555x](https://github.com/advisories/GHSA-m6mh-2hw2-555x) | moderate | the 4.1 range starts at 4.1.2; 4.1.0 and 4.1.1 have the same unfixed code |

Most of the Go and PHP packages are applications (servers, Kubernetes controllers, CMSs),
not libraries, so lockfile searches say little about who runs them; the exposure is in
container and binary scanners that read the same ranges. For the two Rust libraries, at
least 58 public `Cargo.lock` files pin wasmtime 41.0.0 to 41.0.3 and at least 79 pin
ammonia 4.1.0 or 4.1.1.

**A mistake in the Packagist part (found December 10).** The study took every git tag as a
Composer release, because Packagist normally lists every tag. Some projects stopped updating
Packagist: it lists nukeviet 4.0.24, 4.4.01 and 4.6.00 and nothing in between, and dolibarr
nothing after 15.0.3. So the releases three corrections add (nukeviet 4.4.02 to 4.5.07 and
4.5.00 to 4.5.02, dolibarr 16.0.0 to 23.0.1) do lack the fix in their code, but no one can
install them from Packagist, so no lockfile misses an alert because of them. GitHub's
curation team pointed this out when it closed the GHSA-64rr-pp78-62ww correction, and I
withdrew the other two the same day. The study
now keeps only the tags Packagist lists. For pimcore, elgg, moodle, showdoc, tastyigniter
and symfony, the releases the corrections add are on Packagist.

**The same mistake in Go (found December 11).** A weekly check (`corrections/installable.py`)
now asks every registry which versions it publishes and runs depquiet's own check over them.
Its first run found that proxy.golang.org, where `go` downloads modules from by default,
returns 404 for gogs.io/gogs v0.13.4 to v0.14.2, though the tags exist. The three gogs
corrections were withdrawn the same day. The other 33 open corrections each add releases
their registry publishes. The same run showed that depquiet sorted Maven versions wrongly
("M19" before "M2", "3.0.0.Final" before "3.0.0"), which would have reported Tomcat
11.0.0-M3 to M19 and Quarkus 3.0.0.Final as left out though GitHub's ranges cover them; both
corrections were added after 0.83.0, and the fix came before the next release.

### Rejected by hand

Seven flagged advisories were not errors, and show where the method stops:

- symfony/yaml [GHSA-2v3c-qxhr-7vpv](https://github.com/advisories/GHSA-2v3c-qxhr-7vpv): three of its four linked commits are merges, whose diff is the whole merged branch. The 6.4, 7.4 and 8.1 releases it names do have the fix. `ecosystems.py` now skips merge commits.
- typo3/cms-backend [GHSA-68jx-f42c-7599](https://github.com/advisories/GHSA-68jx-f42c-7599): v14 is covered under `typo3/cms-core`, where the code moved.
- nomad [GHSA-c866-8gpw-p3mv](https://github.com/advisories/GHSA-c866-8gpw-p3mv) and zitadel [GHSA-cfjq-28r2-4jv5](https://github.com/advisories/GHSA-cfjq-28r2-4jv5): the vendor lists the affected releases explicitly; the left-out ones have the old code but, most likely, not the change that made it exploitable.
- contrast [GHSA-f5p4-p5q5-jv3h](https://github.com/advisories/GHSA-f5p4-p5q5-jv3h): the advisory calls the release it names a partial fix, on purpose.
- kyverno [GHSA-8p9x-46gm-qfx2](https://github.com/advisories/GHSA-8p9x-46gm-qfx2) and [GHSA-r2rj-wwm5-x6mq](https://github.com/advisories/GHSA-r2rj-wwm5-x6mq): the release left out is a stray `v1.15.20` tag outside the 1.15 branch's sequence.

RubyGems was added on December 5: 740 advisory entries with a fix commit, read at the git tag
like Go. Four were flagged on regular releases; katello is the recent one. The other three are
from 2013 to 2015 releases of mail and fat_free_crm and were not checked further.

### What the automatic pass flagged

| | crates.io | Go | Packagist (2024+) |
|:--|--:|--:|--:|
| Advisory entries with a fix commit | 799 | 3,657 | 1,904 |
| Fix in another repository (skipped) | 0 | 436 | 360 |
| Flagged on a stable release | 2 | 26 | 15 |
| Of those, published since 2025 and checked by hand | 2 | 12 (+ 2 older) | 14 |

Every flag from 2025 on was then checked by hand. Not filed: coder and moodle 4.2 (four
advisories), unsupported branches like Django 5.0, until GitHub decides on that one; craftcms,
whose range is right (the advisory is a bypass of an earlier fix, so only releases with that
fix are affected); nova-tiptap, whose left-out releases belong to the package's new name, which
the advisory covers. Prereleases were flagged too (alphas and release candidates on side
branches) and are left out: nobody should be running them.

## Back to 2020

On December 8, 2026 the same check ran on everything GitHub reviewed since late 2020: 6,668
PyPI advisories, and the advisory entries with a fix commit for crates.io (802), Go (3,688),
Packagist (3,857), RubyGems (554) and npm (4,483). Each flag on a regular release was then
checked by hand against the git history: the first tag that contains the fix, and the date of
each release.

**16 more advisories leave out releases that lack their fix:**

| Package | Ecosystem | Advisory | What is wrong with the range |
|:--|:--|:--|:--|
| pimcore | PHP | [GHSA-3w96-p6vh-c298](https://github.com/advisories/GHSA-3w96-p6vh-c298) | says fixed in 1.5.17, a typo for 10.5.17 (the first tag with the fix); every 10.x release before it is left out |
| langchain-core | PyPI | [GHSA-926x-3r5x-gfhw](https://github.com/advisories/GHSA-926x-3r5x-gfhw) | affected "< 0.3.83" but patched 0.3.84; 0.3.83 lacks the fix |
| go-zero | Go | [GHSA-fgxv-gw55-r5fq](https://github.com/advisories/GHSA-fgxv-gw55-r5fq) | says fixed in 1.4.4 (January 2023); the fix is from March 2023, first in 1.5.1 |
| coder | Go | [GHSA-wcx9-ccpj-hx3c](https://github.com/advisories/GHSA-wcx9-ccpj-hx3c) | says the 2.15 line is fixed in 2.15.3; the backport is in 2.15.4 |
| consul | Go | [GHSA-ccw8-7688-vqx4](https://github.com/advisories/GHSA-ccw8-7688-vqx4) | the 1.10 range starts at 1.10.1; 1.10.0 lacks the fix and no range covers it |
| elgg | PHP | [GHSA-gwpx-q2h9-wxgx](https://github.com/advisories/GHSA-gwpx-q2h9-wxgx) | covers only the 3.x line; 4.0.0 to 4.0.3 lack the fix (4.0.4 has it) |
| contour | Go | [GHSA-5ph6-qq5x-7jwc](https://github.com/advisories/GHSA-5ph6-qq5x-7jwc) | lists 1.14.2, 1.15.2 and 1.16.1 as patched; the vendor's text names only 1.17.1 and 1.18.0, and those three releases lack the fix |
| moodle | PHP | [GHSA-93pj-4p65-qmr9](https://github.com/advisories/GHSA-93pj-4p65-qmr9), [GHSA-m434-m5pv-p35w](https://github.com/advisories/GHSA-m434-m5pv-p35w), [GHSA-xpfv-89vg-r562](https://github.com/advisories/GHSA-xpfv-89vg-r562) | list 3.10.8 and 3.9.11 as patched while their own text says those are affected; the backports are in 3.10.9 and 3.9.12 |
| moodle | PHP | [GHSA-r4xr-m393-778m](https://github.com/advisories/GHSA-r4xr-m393-778m) | says fixed in 4.4.3; the backport is in 4.4.4 |
| vllm | PyPI | [GHSA-6c4r-fmh3-7rh8](https://github.com/advisories/GHSA-6c4r-fmh3-7rh8) | says fixed in 0.18.0; the fix came two days later and first shipped in 0.19.0 |
| symfony | PHP | [GHSA-83c3-qx27-2rwr](https://github.com/advisories/GHSA-83c3-qx27-2rwr) | says fixed in 2.0.19; the CVE and the fix say 2.0.20 |
| scim-patch | npm | [GHSA-9m6g-wc8r-q59c](https://github.com/advisories/GHSA-9m6g-wc8r-q59c) | says fixed in 0.9.1; the git tag has the fix, but the 0.9.1 package on npm was published from an earlier commit and does not. Only reading the published package shows this |
| @fastify/reply-from | npm | [GHSA-v2v2-hph8-q5xp](https://github.com/advisories/GHSA-v2v2-hph8-q5xp) | ends at 9.6.0; a mistaken 10.0.0 from May 2023 lacks the fix (confirmed by Fastify's lead maintainer) |
| dompurify | npm | [GHSA-gx9m-whjm-85jf](https://github.com/advisories/GHSA-gx9m-whjm-85jf) | says the 2.x line is fixed in 2.5.0; the commit it names is in 2.5.1 |

Three of them, scim-patch, reply-from and dompurify, matter less than they look: later
advisories already flag those exact releases, so Dependabot still warns about them.

Five of the six that needed one more check held up and were filed on December 9: Airflow
(its own release notes put the fix in 2.7.3, the advisory says 2.7.1), showdoc, tastyigniter,
nukeviet and AVideo, each a fix commit that came after the release named as patched. mlflow was
dropped: the commit its advisory links does not look like the fix. Not filed: eleven ranges that
skip branches the vendor no longer supported when the fix came out
(Moodle 3.6, 3.7, 3.10 and 4.2, coder 2.25 to 2.28). Rejected by hand: 23, mostly a linked
commit that is a follow-up or a different fix (symfony, aiohttp, coraza, pimcore, adodb,
openclaw), a range that starts later on purpose because the bug came later (craftcms,
fast-uri, cross-spawn), and releases that already had an earlier or backported fix (fat_free_crm, node-red-dashboard).

## Maven

The same check on Maven Central's `-sources.jar` files, over the 4,117 Maven advisory entries
GitHub published since 2021 that link a fix commit. In 656 of them the fix commit is in a
repository other than the one the package's POM names, so the check could not compare them
(often for real: liferay-dxp fixed in liferay-portal, bc-java in bc-csharp). Five changes
brought in 1,600 entries: many Apache POMs name Apache's own Git server instead
of the GitHub mirror, or name no repository, and `org.apache.<project>` then names
`apache/<project>` (Tomcat, Camel, NiFi); and packages Maven Central does not have are read
from the Jenkins, XWiki and GeoServer repositories; Jenkins core's `<scm>` tag carries
attributes, and XWiki's is filled in five POMs up.

It flagged releases under 22 advisories. Five hold up by hand and have a correction:

- **Jakarta EL** (GHSA-v6w3-2prq-h95f, moderate): the range stops at 3.0.4, but
  `org.glassfish:jakarta.el` 4.0.0 and 4.0.1 still have the unfixed token mask. 4.0.2
  (September 2021, before the advisory) has the fix.
- **OpenCMS** (GHSA-c8j6-gqq8-4prj, low): says fixed in 11.0.0, which was tagged two months
  before the fix commit. The fix first shipped in 11.0.1.
- **DolphinScheduler** (GHSA-v7hg-77v9-2445, high): ends at 3.1.9, but 3.2.0 came out before
  the fix and lacks it. The 3.2 branch got the fix in 3.2.1.
- **Apache Tomcat** (GHSA-ff77-26x5-69cr, CVE-2025-31651, low): Apache's text says 9.0.0.M1
  through 9.0.102 and 10.1.0-M1 through 10.1.39, and that 8.5.0 to 8.5.100 are affected too,
  but GitHub's ranges start at 9.0.76, 10.1.10 and 11.0.0-M2. The rewrite code the fix
  replaces is the same in 9.0.0 to 9.0.75 and 10.1.0-M1 to 10.1.9 as in the releases the
  ranges cover ([#12507](https://github.com/github/advisory-database/pull/12507)).
- **Quarkus OIDC** (GHSA-6hc9-cf8x-hf83, CVE-2023-1584, high): says fixed in 2.13.0.Final,
  which came out in September 2022, months before the fix. The fix (session cookie encrypted
  by default) shipped in 3.1.0.Final and was backported to 2.13.8.Final only, so 2.13.0 to
  2.13.7 and every 2.14, 2.15 and 2.16 release, up to 2.16.12, still default to an
  unencrypted cookie ([#12524](https://github.com/github/advisory-database/pull/12524)).

Nine are not filed, because the releases left out are on a branch the vendor no longer
supported when the fix came out, and Apache's advisories list only supported branches:
Tomcat 10.0.x (end of life in October 2022) under seven Tomcat advisories, Camel 3.19 and
Camel 4.13 (both short-lived, non-LTS releases).

Seven were rejected, all because the commit compared is not the fix for that release. Struts
2.3.20.3 is the release Apache names as fixed (with different code); the Spring Framework
commit the advisory links is a different fix, already in 5.3.38, which the advisory itself lists
as affected (it also flagged 6.0.18); Apache CXF 3.2.13 and 3.3.6 fixed the JMX issue by
blocking the RMI registry rebind, while the commit compared removes the feature (3.4.0 and
later); and the Tomcat commit for GHSA-fccv-jmmp-qg76 is an 11.0-only rework, while 8.5.96 and
10.1.16, the releases it flagged, are the ones Apache names as fixed. The other three are
Jenkins plugins, whose security fixes are released from a private repository first, so the
public commit lands later than the release: Maven Artifact ChoiceListProvider 1.3.2 and
Fortify on Demand 6.0.0 already have the permission checks (the commit compared is a
follow-up), and Metrics 4.0.2.7 is inside the advisory's range (the fix shipped in 4.0.2.7.1).
One more is held back until the project's maintainers have seen it.

## NuGet

The same check on the 1,928 NuGet advisory entries GitHub published since 2021 that link a
fix commit (December 11, 2026). A release is the fix repository's tag, counted only if
nuget.org lists that version. 537 entries could be compared; 1,391 were skipped because the
fix is in a repository whose tags are not the package's versions, almost all rightly: the
Magick.NET packages (about 1,000 entries) wrap ImageMagick with their own version numbers,
and the Microsoft.NETCore runtime packages bundle google/brotli.

It flagged one release pair, and it does not hold up: GHSA-6527-9fp8-r4x6 lists only the
standalone Microsoft.AspNetCore.WebUtilities 2.3 packages, on purpose. On .NET 8 to 11 the
fix ships in the shared framework with the runtime updates, so the 8.0.0 and 11.0.0 package
versions it flagged are not what an application runs. **No NuGet correction is proposed.**

## How it was measured

### PyPI: ranges against fix commits (`pypi_tags.py`, `pypi_code.py`)

1. GitHub's reviewed advisories ([github/advisory-database](https://github.com/github/advisory-database)),
   PyPI packages with a GitHub fix commit: 4,208 (advisory, package, repository) entries.
   TensorFlow is left out (fixes in C++, which the code check cannot read).
2. `pypi_tags.py`: for each release with a git tag, whether the tag contains the fix commit,
   or a commit with its subject or a "cherry picked from" note. Candidates: releases no range
   covers that lack the commit, with a covered release below and a fixed release above, and
   "fixed" versions whose tag lacks the commit. 336 entries had candidates.
3. `pypi_code.py`: the fix's diff, and the changed files at each candidate's tag. A candidate
   lacks the fix when it has at least 80% of the lines the fix removes (3 or more) and at most
   20% of those it adds, while the first release with the commit has 80% of the added lines.

The tags alone were wrong more often than right. The code check could read 275 of the 336
entries, 369 checks counting "left out" and "wrong fixed version" apart: the code showed the
fix already there (a backport) in 207, a fix that only adds lines in 95, and something
unclear in 45. 22 were confirmed. By hand, 6 of those were
dropped (the "fix" was a requirements or `setup.py` pin, or tags of another package were read
as this one's), leaving 16, in 13 advisories, plus nltk (see `pypi_results.json` for why the
study's stricter rule had left it as mixed). Most are old branches of OpenStack, Salt, Zope
and Plone; the five in the table above are the recent ones.

### npm: the same check on published tarballs (`npm_tarballs.py`)

6,242 npm advisories link a fix commit. The check ran on the tarballs from the npm registry,
not on tags. It confirmed one release: @fastify/reply-from 10.0.0, which came out before the
fix the advisory dates to 9.6.0. Most npm packages ship built code (`dist/`) rather than the
source the fix changes, so the lines rarely compare: 3,126 entries came out unclear. The
first run also produced a false positive, remark-html 14.0.0, from reading one of an
advisory's two entries; the script now merges them. npm is not where this method works.

### Reach (`reach.py`)

GitHub code search for each left-out release in `uv.lock`, `poetry.lock` and `*.txt` files;
each result fetched and parsed, counted only when it pins exactly that package and release
(`sentence-transformers==5.13.1` is not transformers 5.13.1). Forks are left out. Only counts
are published here, not the repositories.

## Reproduce

Each script takes a work directory. `pypi_tags.py` and `npm_tarballs.py` read
`<dir>/adb`, a clone of github/advisory-database
(`git clone --depth 1 --filter=blob:none --sparse ...; git sparse-checkout set advisories/github-reviewed`),
and `pypi_tags.py` needs `<dir>/stale/repos/<owner>__<repo>`, a `--bare --filter=tree:0`
clone of each fix repository. `reach.py` uses `gh api` (code search needs a token).

`ecosystems.py --adb <clone> --ecosystem crates.io|Go|Packagist --work <dir> --out <file>`
reads the same clone; it needs network access to crates.io (Rust), GitHub's git service
and raw.githubusercontent.com. It resumes from `<file>.partial.jsonl`.
