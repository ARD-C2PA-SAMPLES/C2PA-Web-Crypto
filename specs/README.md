# Vendored specification text

These plain-text specification renderings are vendored **verbatim** so the section +
line-number citations in the source comments (e.g. `§18.6.1 (line 5246)`,
`§14.5.1.1 (ll. 2413–2423)`) stay valid and repeatable.
 The line numbers in code comments refer to **these** files.

| File | Specification | Source |
|---|---|---|
| `c2pa-2.4.txt` | C2PA Technical Specification 2.4 | https://spec.c2pa.org/specifications/specifications/2.4/specs/C2PA_Specification.html |
| `cawg-identity-1.2.txt` | CAWG Identity Assertion 1.2 | https://cawg.io/identity/ |

Each is a text extraction of the published HTML specification (captured 2026-07-01).
They are reference material only, not part of the shipped package (`specs/` is excluded
from the npm tarball by `package.json` `files`).

**Do not reflow or re-extract these files in place** — doing so shifts every line number
and silently invalidates the citations. If a spec version is bumped, add the new file
alongside (e.g. `c2pa-2.5.txt`) and update the comments that move to it, rather than
overwriting.

© their respective publishers (Coalition for Content Provenance and Authenticity;
Creator Assertions Working Group). Included here under the terms under which the
specifications are made publicly available, for reference use.
