# Contributing

Build, test and code generation commands, and the repo's conventions, are in [AGENTS.md](AGENTS.md).

## Running CI on Gitea (self-hosted m720q KVM runner)

`.gitea/workflows/acceptance.yml` runs the same shards as GitHub (`scripts/ci/plan-shards.py`, one throwaway VM per shard via `scripts/ci/acc-vm.sh`) on Thomas's Gitea, https://gitea.tinks.us/inkstom/opnsense-go/actions (runner label `m720q-kvm`), on 26.7 (26.1 is opt-in, as on GitHub), plus build, vet, golangci-lint and `make all` drift. A newer run on the same ref cancels the older one.

- **Push a branch**: tests the packages changed against Gitea's `main` (the full suite when Gitea has no `main`, or when go.mod, core code or the harness changed). Gitea rejects pushes from shallow clones (`git fetch --unshallow` first). For commits without `.gitea/workflows/` it falls back to `.github/workflows/`, whose `ubuntu-latest` jobs never start there, so only push commits that contain it.
  ```bash
  git push https://gitea.tinks.us/inkstom/opnsense-go.git <branch>
  ```
- **Dispatch** to pick packages and lanes (or Actions > Acceptance (m720q) > Run workflow in the web UI). `packages` defaults to `./...`, `lanes` to `26.7`:
  ```bash
  curl -fsS -X POST -H "Authorization: token $GITEA_TOKEN" -H 'Content-Type: application/json' \
    https://gitea.tinks.us/api/v1/repos/inkstom/opnsense-go/actions/workflows/acceptance.yml/dispatches \
    -d '{"ref": "refs/heads/<branch>", "inputs": {"packages": "./pkg/cron/...", "lanes": "26.1 26.7"}}'
  ```
