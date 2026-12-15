# Exposure Stage 4

Run from the repository root.

```sh
docker build -t exposure-stage-4 stage-4
docker run --name exposure-stage-4 -d -e PORT=8080 -p 8080:8080 \
  -v exposure-stage-4-data:/data exposure-stage-4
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
Stage 4 accepts exports from the frozen Stage 1, Stage 2 and Stage 3 services.
Retries replay their original status and body. When importing an earlier-stage
export, Stage 4 preserves the available history and uses its highest accepted
day as the earliest permitted late-scan date and knowledge cutoff. Handle exports
as credentials because they contain current and historical bearer tokens.

Add `as_of=<day>` to `GET /summary`, `GET /exposures`, or
`GET /deployments/{deployment_id}` to read an end-of-day snapshot. Exposure
records include `via`, the top-level packages that reach the vulnerable package
through the deployed versions' requirements.

Late scans can correct up to 14 days of history. On the summary and exposure
endpoints, add `known=<day>` with `as_of` to read from the requests the service
had accepted by the end of that knowledge day. Advisory amendments may change
an exposure's fix-by day. Exposures show the end of their current risk acceptance
in `accepted_until`.

The planner ranks eligible targets by immediate risk reduction and can schedule
multiple upgrades together on one deployment to satisfy the resulting release
requirements. Maintenance windows, freezes, yanks, and ecosystem slot sharing
apply to the entire plan. Active risk acceptances contribute zero risk and their
exposures are excluded when choosing what to fix.
