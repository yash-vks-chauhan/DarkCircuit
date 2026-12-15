# Exposure Stage 2

Run from the repository root.

```sh
docker build -t exposure-stage-2 stage-2
docker run --name exposure-stage-2 -d -e PORT=8080 -p 8080:8080 \
  -v exposure-stage-2-data:/data exposure-stage-2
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
Stage 2 accepts exports from the frozen Stage 1 service and continues those
packages in the `plain` ecosystem. It preserves the original status and body
when replaying a response completed before import. Handle exports as credentials
because they contain current and historical bearer tokens.

The planner ranks eligible upgrades by immediate fleet risk reduction,
including the effect of advisories a target would introduce. It accumulates
the benefit over deployments for upgrades sharing a slot and re-ranks choices
as deployment and package pairs receive upgrades. The maintenance window,
freeze schedule, and yanked releases govern what can be selected on a plan day.
