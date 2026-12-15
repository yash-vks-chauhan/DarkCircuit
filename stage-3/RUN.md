# Exposure Stage 3

Run from the repository root.

```sh
docker build -t exposure-stage-3 stage-3
docker run --name exposure-stage-3 -d -e PORT=8080 -p 8080:8080 \
  -v exposure-stage-3-data:/data exposure-stage-3
```

`GET /health` reports readiness. Initialize the fleet with `POST /_test/reset`,
or restore a saved export with `POST /_test/import`. Open
`http://localhost:8080/dashboard` and enter the ops token to see fleet risk and
open exposures. The ecosystem filter applies to the exposure table. Refresh
reads the current fleet with the same token and filter.

The named volume persists the SQLite journal across restarts and container
replacement. Every mutation commits its response and the information needed
to restore state before the server sends the response. `GET /_test/export`
captures a consistent snapshot of that journal and reset configuration.
Stage 3 accepts exports from the frozen Stage 1 and Stage 2 services. Imported
releases have no requirements. Retries replay the original status and body.
After importing an earlier-stage export, the earliest available historical day
is its highest accepted day. Stage 3 exports preserve that history boundary.
Handle exports as credentials because they contain current and historical bearer
tokens.

Add `as_of=<day>` to `GET /summary`, `GET /exposures`, or
`GET /deployments/{deployment_id}` to read an end-of-day snapshot. Exposure
records include `via`, the top-level packages that reach the vulnerable package
through the deployed versions' requirements.

The planner ranks eligible targets by immediate risk reduction and can schedule
multiple upgrades together on one deployment to satisfy the resulting release
requirements. Maintenance windows, freezes, yanks, and ecosystem slot sharing
apply to the entire plan.
