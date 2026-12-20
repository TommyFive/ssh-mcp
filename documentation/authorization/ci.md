# Supplemental CI for this fork

The existing full CI and full Git history checks remain required. These two
workflows use read-only repository permissions, pinned actions and Node 24.
Neither publishes artifacts nor deploys code.

## Manual Mac verification

Only the repository owner can start the job on `main`. It checks whitespace,
Git history, the locked dependencies, build, types, selected authorization
tests and MCP discovery over stdio. SSH fixtures and multi-platform tests stay
in the hosted suite.

1. Review the complete current `main` commit, dependency sources, workflow
   and test inputs before dispatch. Use an isolated trusted checkout.
2. Wait until other repository jobs finish. In Actions, run **Reviewed Mac
   checks** on `main` once. Record the numeric run ID and verify the head SHA.
3. Supply `REPO` (owner/name), `RUN`, `SHA` and the path to the separately
   installed, trusted `DISPATCH` controller. Compute the workflow hash from
   the reviewed commit in the trusted checkout.

```sh
set -eu
git cat-file -e "$SHA:.github/workflows/verify-mac.yml"
digest=$(git show "$SHA:.github/workflows/verify-mac.yml" | shasum -a 256 | cut -d ' ' -f 1)
python3 -B "$DISPATCH" check "$REPO" "$RUN" "$SHA" "$digest"
python3 -B "$DISPATCH" run "$REPO" "$RUN" "$SHA" "$digest"
```

The runner label identifies one run and attempt. It provides no authorization.
Use only an ephemeral runner with the controller's independent queue, owner,
workflow and cleanup checks. Never attach a persistent worker to this public
repository. Cancel the pending job if admission cannot proceed. Verify success
and removal of the runner before releasing the host.

## Weekly lockfile audit

**Weekly lockfile audit** runs on GitHub-hosted Linux on Tuesdays at 05:17 UTC
and can also be triggered by the owner on `main`. It includes development
dependencies. High or critical findings and audit errors fail the job.
Check that scheduled workflows are enabled on the fork. No local runner is
needed for this audit.
