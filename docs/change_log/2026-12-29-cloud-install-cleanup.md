# Cloud install clean-up after the public release

Date: 2026-12-29. Install scripts and documentation; no application behaviour changed.

**Why.** The first install of 0.1.3 from the public repository was started with
`deploy-cloudrun.sh`, the quick test script, by mistake. It began a build with no model keys, and
would have published a web terminal with the login `admin` / `changeme`. The right script then
warned about three missing buckets and pointed to the wrong fix.

| File | Change |
|---|---|
| `cloud_install/deploy-cloudrun.sh` | Says it is a quick test and names the normal installer. Before changing or building anything, it stops if no model key is set, or if the password is empty, `changeme` or `placeholder`. The old text saying only Gemini works is gone |
| `cloud_install/provision-gcp-project.sh` | Creates a bucket for every pillar in `framework/cloud/resolver.py`. It made three of the six |
| `cloud_install/deploy-cloudrun-secrets.sh` | The missing-bucket warning says it does not stop the deploy, and how to create the buckets |
| `cloud_install/setup-deploy-server.sh` | The generated `deploy.env` leaves the quick-deploy password blank instead of `changeme` |
| `cloud_install/version/` | The examples use `your-branch`, not a branch that is absent from this repository |
| `AGENTS.md`, `first_moves/tool.py` | Name `main` and the ADRs, not a private branch and workspace. A docstring only: First Moves stays frozen |

**Before re-running `provision-gcp-project.sh` on an existing project:** it keeps buckets and files,
as before, but sets every auto-delete rule back to 90 days, and 365 for `common`. If you keep files
longer, set your own rule again straight afterwards.

**Checked.** `bash -n` on every install script, and `tests/framework/test_cloud_install_guards.py`
with a fake `gcloud`. Not run against a real project.

**Not changed.** The local `docker-compose` files still default to `changeme`. Cloud Build still
checks only the first three pillar buckets and `common`.
