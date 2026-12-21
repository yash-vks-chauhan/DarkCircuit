# How DarkCircuit built Exposure

**[Watch the BAND handoff](https://youtu.be/6p6PvsRjCKw?t=108)** · [Recreate the setup](#recreate-the-setup) · [Trace a failed review](#the-timeout-that-took-two-repairs) · [Time and cost](#time-and-cost) · [Run the app](README.md#run-stage-4)

The first revision the engineer handed over passed all eight released checks. The reviewer found two failures outside that suite. Retrying a refused request could change a deployment, and a second build could not restore the first build’s saved state. Both findings went back to the engineer in one review.

**Nine reviews led to five returns covering six findings.** The engineer repaired the product in new commits. The coordinator closed each stage only after the reviewer tested the replacement.

![Time from assignment to verdict. Stage 1 took 35 minutes 10 seconds, Stage 2 took 15 minutes 23 seconds, Stage 3 took 19 minutes 35 seconds, and Stage 4 took 13 minutes 3 seconds. Repairs occurred in Stages 1 and 3.](docs/stages.svg)

Each row starts at the owner’s assignment. Gold spans run from an engineer handoff to a reviewer response. The orange spans include the coordinator’s return and the engineer’s repair. The chart excludes the pauses between stages. [Source timestamps](room.json)

## Three seats, one repository

| Original mandate | Effort | Responsibility |
| --- | --- | --- |
| [DC Coordinator](mandates/dc-coordinator.md) | Medium | Send both seats the same requirements, settle ambiguities and record the verdict. |
| [DC Engineer](mandates/dc-engineer.md) | High | Own the product files, commit changes, run the released checks and hand over the exact revision. |
| [DC Reviewer](mandates/dc-reviewer.md) | High | Design independent cases during the build, verify the commit and report what failed or remains uncertain. |

A single writer kept two agents from editing the same files. All 16 product commits came from the engineer. That left the reviewer free to work from the specification before seeing the implementation. The coordinator spent 42 of its 53 messages delivering requirements. The two technical seats used higher reasoning effort for implementation and testing.

## Recreate the setup

1. **Start clean.** Create a new room in BAND Desktop and an empty result repository. Use fresh sessions. Keep the practice repository, organizer kit and future specifications outside the agents’ working directory.
2. **Create three seats.** Give each a distinct handle, session and Git identity. Point all three at the result repository. Load the linked mandate as that seat’s instructions. All three used Codex with `gpt-6.2-sol`, the `codex-app-server` transport and subscription authentication.
3. **Set the operating limits.** The run used `workspace-write`, approval mode `never`, access to each seat’s own chats and no external skills. Web search, memory, apps, plugins, sleep and additional agents were disabled. Only the coordinator could add seats to the room. The single-writer rule came from the mandates. The shared workspace itself allowed writes.
4. **Prepare one isolated runner.** Docker ran under Colima on an 8 GiB Mac. One check ran at a time so two builds would not compete for memory. The engineer handed the runner over to the reviewer with the tested revision.

<details>
<summary><strong>What failed in rehearsal and how to reproduce the check setup</strong></summary>

The toy exercise exposed three problems before the competition. The sandbox blocked writes to Git metadata, the agents could not reach the Docker socket, and a coordinator waited for a reply that BAND would deliver only after its turn ended.

The competition used a separate writable Git directory and a host process for isolated checks. Direct mentions started new turns. After a handoff, the sender ended its turn immediately. The host scripts were local setup tools. To reproduce their behavior with the [organizer kit](https://github.com/band-ai/starfield-buildathon-2026), follow these steps.

1. Keep the Git directory separate from the stage files. Set the work tree explicitly. Exclude temporary test reports from the product history.
2. Refuse requests for other stages or uncommitted changes. Send the host a Git bundle of the committed revision and its full ID.
3. Clone the bundle into a clean directory. Verify that the checked-out ID matches the handoff. The host supplies the command, paths and Docker settings. The agents never need the Docker socket.
4. Run the command below from the installed kit. Set `CLEAN_CLONE` to the absolute checkout path, `STAGE` to the current stage number and `REPORT_DIR` to a new output directory for each request.

```sh
python -m harness run --track exposure --repo "$CLEAN_CLONE" \
  --stage "$STAGE" --mode isolated --out "$REPORT_DIR"
```

Save the report with the revision ID and release the runner. Repeat from a separate checkout for the reviewer. The 12 engineer runs and nine reviewer runs occupied about 3.1 minutes in total.

</details>

## One assignment per stage

**Dispatch.** The owner sent the coordinator one assignment per stage. The coordinator mentioned both recipients on every part of the complete task and applicable specifications. The four deliveries took 6, 10, 12 and 14 parts. This took more messages than sharing a summary, but both seats could check the same acceptance criteria.

**Build and handoff.** For each stage after the first, the engineer copied the previously accepted folder and extended only the new one. The handoff included the full commit ID, changed files, reproduction steps, results and open risks. The reviewer checked the worktree and revision before repeating the released suite.

**Return or accept.** A return identified the commit, failing input, expected result and actual result. The coordinator routed the repair. The engineer committed a fix and requested a fresh review. On acceptance, the coordinator reported the revision, evidence and limitations, then stopped until the next owner assignment.

## The timeout that took two repairs

The planner had one second to answer a request. The coordinator asked the reviewer to try a dense dependency case in Stage 3. What happens when no combination of package versions can work?

| Revision | What the reviewer observed | Verdict |
| --- | --- | --- |
| [`3621ba5`](https://github.com/yash-vks-chauhan/DarkCircuit/commit/3621ba59a2083150cbe0ddf8980360db2e623bfe) | All 26 released checks passed. Two impossible plans involving 18 and 21 packages were still running after 4.07 seconds. | **Return** |
| [`e9fffee`](https://github.com/yash-vks-chauhan/DarkCircuit/commit/e9fffeea7b1ab088c20e3ba6974ed2dd3fc0ed2a) | Ruling out impossible versions cleared both examples in under 1 ms. A new 19-package case with conflicting ranges still ran past four seconds. | **Return** |
| [`2dd49f4`](https://github.com/yash-vks-chauhan/DarkCircuit/commit/2dd49f4ed5d7f682811bf2304e780557e62136af) | Checking conflicting ranges earlier brought all three cases to about 1 ms each. Feasible cases still produced upgrades. | **Accept** |

The reviewer timed those examples inside the service, before HTTP overhead. The positive cases matter because a planner that always returned an empty plan would also finish quickly.

<details>
<summary><strong>Find all nine handoffs in the original BAND export</strong></summary>

Run this from the repository root with Python 3. It prints each matching room message in UTC, including the sender, without changing the export. Search for a revision in the output to follow the discussion.

```sh
python3 - <<'PY'
import json, re
from pathlib import Path

room = json.loads(Path("room.json").read_text(encoding="utf-8"))
revisions = "c04570d 1d638b8 bf4f0e7 50b8435 60ab67d 3621ba5 e9fffee 2dd49f4 37294f4"
for event in room["messages"]:
    if event["messageType"] != "text":
        continue
    text = event["content"]
    if any(rev in text for rev in revisions.split()):
        print(event["insertedAt"], event["senderName"])
        print(re.sub(r"@\[\[.*?\]\]", "", text).strip(), "\n")
PY
```

</details>

## Time and cost

The full run, from the first assignment to the last verdict, took **2 h 03 min 10 s**. The four active intervals totalled **1 h 23 min 12 s**. Pauses between assignments account for the remaining 40 minutes. The organizers calculate the official delivery time from seat activity.

| Stage | Reviews | Returns | New product commits | Cumulative checks |
| --- | ---: | ---: | ---: | ---: |
| 1 | 4 | 3 | 10 | 8/8 |
| 2 | 1 | 0 | 2 | 20/20 |
| 3 | 3 | 2 | 3 | 26/26 |
| 4 | 1 | 0 | 1 | 32/32 |

Independent review took **25 min 48 s** across the nine handoffs. Repairs took another **20 min 59 s** from the coordinator’s return to the next handoff. The reviewer repeated the released checks on every accepted revision and tried additional cases.

The existing Codex subscription covered all five sessions across the three seats, with **₹0 in additional spending**. The [usage report](usage.json) records model consumption separately.

| Uncached input tokens | Cached input tokens | Cache writes | Output tokens |
| ---: | ---: | ---: | ---: |
| 815,858 | 50,230,795 | 0 | 236,761 |

## What remained open

The reviewer checked the dashboard in a simulated browser during the run. Separate [desktop](docs/fleet.png) and [phone](docs/fleet-mobile.png) checks followed the final verdict. Two later tests exposed limits in the unchanged planner.

- **Response time.** A synthetic 150-deployment workload took 1.176 seconds over HTTP in Stage 4, above the one-second budget.
- **Upgrade choice.** In a two-package example, a supporting upgrade raised risk from 1 to 100. A different compatible version would have brought risk to zero.

The released checks do not determine the hidden results. For another project, reuse the [three mandates](mandates/) and the review procedure. Supply the new requirements in the room and replace the stage checks on the host.
