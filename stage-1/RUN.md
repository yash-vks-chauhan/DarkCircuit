# Exposure Stage 1

Run these commands from the repository root.

```sh
docker build -t exposure-stage-1 stage-1
docker run --name exposure-stage-1 -d -e PORT=8080 -p 8080:8080 \
  -v exposure-stage-1-data:/data exposure-stage-1
```

`GET /health` reports readiness. `POST /_test/reset` seeds the teams,
deployments and credentials. The named volume keeps the SQLite database and
journal across container restarts and recreation.

Each mutation commits its request and response before the server sends the
response. The service replays accepted changes at startup. State export and
import transfer this journal and the reset configuration. Exports can move
between independently built images. Before replacing state, the service
verifies the format and checksum, then replays each request to verify its
stored status and response. Treat exports as credentials because they contain
current and historical bearer tokens.

The planner scores released upgrades by the immediate change in risk, including
advisories the target version would introduce. It ranks upgrade candidates that
close an open exposure by risk reduction and fills the available slots while
eligible deployment and package pairs remain. Ties favor more closed exposures,
then the oldest equally scoring target within each pair.
