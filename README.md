# Exposure

**DarkCircuit** · Yash Chauhan · [Dark Factory Hackathon](https://starfieldlabs.ai/ai-hackathons/dark-factory-hackathon) · Exposure track

Exposure helps an operations team decide which packages to upgrade together when maintenance time is limited. It also preserves the evidence behind a decision. If a scan arrives late, the team can look up what it knew that night and what it knows now.

**[Watch the demo](https://youtu.be/6p6PvsRjCKw)** · [BAND handoff at 1:48](https://youtu.be/6p6PvsRjCKw?t=108) · [Run Stage 4](#run-stage-4) · [How the agents worked](FACTORY.md)

[![Fleet risk for day 15 measured 17,126 with information available that night and 56,711 with information through day 44. Watch the comparison.](docs/risk.svg)](https://youtu.be/6p6PvsRjCKw?t=164)

## One day, two answers

In the film, the on-call team saw 24 open exposures on day 15. By day 44, new evidence put that earlier count at 25, including four that the team now knew had been exploited. The risk estimate more than tripled.

The API separates the day under review (`as_of`) from the date through which evidence is available (`known`). Hold the first one fixed and change the second.

| Query on the film’s fleet | Open | Exploited | Risk |
| --- | ---: | ---: | ---: |
| `GET /summary?as_of=15&known=15` | 24 | 0 | 17,126 |
| `GET /summary?as_of=15&known=44` | 25 | 4 | 56,711 |

The dashboard shows the current fleet. The API also proposes upgrades that satisfy package dependencies, maintenance windows and shared slot limits. A plan leaves the deployment unchanged until a scan reports what actually ran.

## Run Stage 4

Start from the repository root with Docker running, curl 7.71 or newer and port 8080 free. Each stage builds independently. Stage 4 includes every earlier feature.

```sh
docker build -t darkcircuit-docs-demo:stage4 stage-4
docker run --rm -d --name darkcircuit-docs-demo \
  -p 127.0.0.1:8080:8080 -e PORT=8080 darkcircuit-docs-demo:stage4
curl -fs --retry 10 --retry-all-errors --retry-delay 1 \
  http://127.0.0.1:8080/health && echo
```

<details>
<summary><strong>1. Load the five deployments shown below</strong> · Python 3, standard library only</summary>

Run this in a shell on the Docker host. Use the fresh demo container only. The reset call replaces its fleet. All tokens below are invented for this local example.

```sh
python3 - <<'PY'
import json
from itertools import count
from urllib.request import Request, urlopen

keys = count(1)

def call(path, role="ops", **body):
    headers = {"Authorization": "Bearer sample-" + role}
    data = None
    if body:
        headers["Idempotency-Key"] = "demo-" + str(next(keys))
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = Request("http://127.0.0.1:8080" + path, data=data, headers=headers)
    with urlopen(req, timeout=10) as response:
        return json.loads(response.read() or b"null")

fleet = {"checkout": 0, "reports": 2, "billing-api": 1, "metrics": 3, "edge": 1}
call("/_test/reset", teams=[dict(team_id="ops-team", token="sample-team")],
     deployments=[dict(deployment_id=name, team_id="ops-team", criticality=2,
                       windows=list(range(7))) for name in fleet],
     feed_token="sample-feed", scanner_token="sample-scanner", ops_token="sample-ops")

packages = []
for n, (eco, pkg, severity) in enumerate([
    ("plain", "cache", 96), ("wren", "bridge", 80),
    ("crane", "format", 92), ("heron", "stream", 50)
], 101):
    package = dict(ecosystem=eco, package=pkg)
    for version in ("1.0.0", "2.0.0"):
        call("/releases", "feed", day=0, version=version, **package)
    call("/advisories", "feed", day=0, advisory_id=f"ADV-{n}", **package,
         ranges=[dict(introduced="1.0.0", fixed="2.0.0")],
         severity=severity, likelihood=100)
    packages.append(dict(version="1.0.0", **package))

for name, index in fleet.items():
    call(f"/deployments/{name}/scans", "scanner", day=0, packages=[packages[index]])

call("/advisories/ADV-102/exploited", "feed", day=18, since=0)
print("Current fleet", call("/summary"))
for cutoff in (0, 18):
    result = call(f"/summary?as_of=0&known={cutoff}")
    print("Day 0 risk using evidence through day", cutoff, "=", result["risk"])
PY
```

</details>

**2. Open [the dashboard](http://127.0.0.1:8080/dashboard).** Enter `sample-ops` and choose **Open fleet**. Select **Wren** and refresh. Only `billing-api` and `edge` should remain in the table. The summary still covers all five deployments.

[![Stage 4 dashboard for the local example. Five open exposures, two overdue, two exploited and a fleet risk score of 5,180.](docs/fleet.png)](docs/fleet.png)

**3. Compare the two readings.** The sample records a report on day 18 that exploitation began on day 0. The script prints the original day 0 risk of **796** and the revised estimate of **3,676**. The dashboard shows **5,180** for day 18 because two fixes are now overdue. The film uses a larger fleet.

[Phone view](docs/fleet-mobile.png) · [Storage, restart and import instructions](stage-4/RUN.md)

Stop the disposable container with `docker stop darkcircuit-docs-demo`. Keep any state exports private. They contain bearer tokens.

## Four independently runnable stages

| Run instructions | What changed | Accepted commit | Released checks |
| --- | --- | --- | ---: |
| [Stage 1](stage-1/RUN.md) | Scans, advisories, plans and restart recovery | [`50b8435`](https://github.com/yash-vks-chauhan/DarkCircuit/commit/50b8435f3ad5d7390739006c48bf26040bbd6ed3) | 8/8 |
| [Stage 2](stage-2/RUN.md) | Four ecosystems and the browser dashboard | [`60ab67d`](https://github.com/yash-vks-chauhan/DarkCircuit/commit/60ab67d954649f37d0dc64adf9f8b15c6c9b056c) | 20/20 |
| [Stage 3](stage-3/RUN.md) | Dependent upgrades and historical queries | [`2dd49f4`](https://github.com/yash-vks-chauhan/DarkCircuit/commit/2dd49f4ed5d7f682811bf2304e780557e62136af) | 26/26 |
| [Stage 4](stage-4/RUN.md) | Late scans, corrections and accepted risk | [`37294f4`](https://github.com/yash-vks-chauhan/DarkCircuit/commit/37294f4d31849118af60ba0f5b4bcc9aaaf01ae3) | 32/32 |

The engineer and reviewer each ran the cumulative checks on the same commit. The results overlap across stages. Only the organizers can score the hidden tests and the held-back simulation.

## Follow the evidence

The Stage 3 planner passed all 26 released checks and still timed out. [Follow the two repairs](FACTORY.md#the-timeout-that-took-two-repairs) or inspect the [seat instructions](mandates/), [full BAND room](room.json) and [token usage](usage.json).
