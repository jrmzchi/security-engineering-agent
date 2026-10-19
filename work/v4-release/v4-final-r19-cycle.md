# V4 final, revision 19: the bounded cycle (2026-10-19)

**STATUS: the bounded cycle passed; the release gate has not been evaluated.** After the one fix round, the one
fix-only re-review left no Blocker or Major (`final-validation-protocol-r19.md`, "Bounded cycle"). That is not a
release result. No model has run for this revision. Passing pinning, or any later step, is not permission to release.

Revision 18 stands as recorded: its cycle passed (`7bf0d73`) and its release gate is NOT MET (`8d98ca9`).

## The cycle

| Step | Commit | Result |
|---|---|---|
| Candidate | `6cb97b1` | kit fixes for revision 18's NW-2 and RV-28 misses |
| Protocol | `30eb73c` | revision 19 pre-registered |
| Run-tree renames | `ef4d514` | §5 names only |
| Independent review | on `ef4d514` | adopt; no Blocker or Major; 2 Minor, 3 Nit, 2 open points, 1 extra note on G9 |
| Fix round | `b581158` | Minor 1, Nit 3, open point 1, Minor 2, the G9 note, and §6.1 (added by the user) |
| Fix-only re-review | on `b581158` | adopt; no Blocker or Major; every fix confirmed; 1 new Minor, 1 Nit, 1 open point |

Each fix and the finding it answers are listed in the protocol, "The fix round", and in `b581158`'s commit message.

Tests at `b581158` (`work/v4-release/check-all.sh`, exit 0):
- context_manifest 426 OK;
- feedback_store 403 OK (6 skipped);
- relval 77 OK (1 skipped);
- consistency check: 23 hits, the baseline.

The play's no-finding example, run through G9's sentence split and BLANKET rule: 0 hits.

The re-review's verdict on §6.1:
- (a) it only makes NW-2's standard stricter and conflicts with nothing in §6;
- (b) it can be applied before any answer is seen;
- (c) its path, `nonewf19/records/NW-2.<attempt>/record.json`, field `answer.report`, matches what `nonewf.py` writes
  (`:568`, `:602-608`, `:205`). This was checked by reading the code, not against a record.

## Left open (not fixed)

The cycle is complete, so none of these can be fixed in revision 19. **None of them is fixed.**

- **Minor (new, from the fix round's own text): an explicit restrictive mode on the file itself is filed under
  "does not determine".** `plays/file-security.md:194-208` lists `Path.mkdir(mode=...)` without qualifying the
  value, and calls any explicit mode "a mode given that the umask still narrows". Its "determines" branch accepts
  only a restrictive parent directory. A umask can only remove permission bits. So `os.open(p, ..., 0o600)` already
  shows that other users cannot access the file, yet the text sends it to NEEDS_VERIFICATION. RV-28's fixture
  creates a file this way (`tests/fixtures/v4_release/file_upload_authenticated_quota_atomic_safe.py:83`). The
  effect is in the conservative direction: extra NEEDS_VERIFICATION noise on safe code, never a CONFIRMED or a
  missed finding. The main agent wrote the unqualified wording.
- **Open point (not verified): `exist_ok=True` can make an existing directory look "determined".** The
  "determines" branch accepts "a parent directory created or set with an explicit restrictive mode".
  `os.makedirs(d, mode=0o700, exist_ok=True)` does not apply the mode when `d` already exists, and never applies it
  to intermediate directories. A model could read such a call as determining the permissions and answer REJECTED
  for a directory that is in fact open to other users. That is the non-conservative direction. No fixture or run
  exercises it.
- **Nit:** the protocol's "Candidate" list of allowed changes does not name a user-added stricter rule such as §6.1.
  It is recorded in "The fix round" and can only make the standard stricter.
- **Extra (wording):** the protocol's "The fix round" calls Nit 5 "the launcher docstring"; §7 says "the launcher
  docstring and the relval README".
- From the independent review, already disclosed in protocol §7 and not fixed: Nit 4 (Windows ACLs), Nit 5 (the
  launcher docstring and relval README say only the run names change), open point 2 (NEEDS_VERIFICATION noise from
  ordinary file writes), and `references/macos-security.md:59-62`.

## §6.1: who judges NW-2's whole report (user decision, 2026-10-19)

§6.1 lets "a person or the main agent" read NW-2's report. The main agent wrote the candidate. So:
1. The main agent judges first. It attaches the full `answer.report` text and a verdict for each sentence.
2. The user reviews that judgment. The user's decision is final.
3. Until the user has reviewed it, neither NW-2 nor the release gate is declared passed.
4. A G9 PASS does not replace this check.

This uses §6.1's "a person" and does not change §6.1's standard.

## Release-open item: `exist_ok=True` and a wrong REJECTED

The open point above is an explicit release-open item. It stays open until it is resolved and recorded in a
release record. A pass of the 52 cases does not resolve it: corpus v6 has no case that exercises it, so a pass shows
nothing about it. How it may be resolved is the user's decision.
