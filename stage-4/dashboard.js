const byTestId = (id) => document.querySelector(`[data-testid="${id}"]`);
const access = document.getElementById("fleet-access");
const fleet = document.getElementById("fleet");
const error = byTestId("dashboard-error");
const refresh = byTestId("dashboard-refresh");
const ecosystem = byTestId("exposures-ecosystem");
const exposures = byTestId("exposures");
const status = document.getElementById("exposure-status");
const summaryFields = ["day", "open_exposures", "overdue", "exploited_open", "risk"];
let activeToken = null;
let requestNumber = 0;

async function read(path, token, keepIntegers) {
  const response = await fetch(path, {headers: {Authorization: `Bearer ${token}`}});
  if (response.status === 401 || response.status === 403) {
    throw new Error("Enter a valid operations token to view the fleet.");
  }
  if (!response.ok) {
    throw new Error("The fleet could not be loaded. Try again.");
  }
  // Preserve decimal text for integer values beyond JavaScript's safe range.
  return JSON.parse(await response.text(), (key, value, context) => (
    keepIntegers.includes(key) && typeof value === "number" ? context?.source ?? String(value) : value
  ));
}

function cell(row, text, id, className) {
  const td = row.insertCell();
  td.textContent = text;
  if (id) td.dataset.testid = id;
  if (className) td.className = className;
  return td;
}

function showExposures(data) {
  const rows = document.createDocumentFragment();
  for (const exposure of data.exposures) {
    const id = `exposure-${exposure.deployment_id}/${exposure.advisory_id}`;
    const row = document.createElement("tr");
    row.dataset.testid = id;
    cell(row, exposure.deployment_id);
    cell(row, exposure.advisory_id);
    cell(row, `${exposure.ecosystem} ${exposure.package}`, `${id}-package`);
    cell(row, exposure.version, `${id}-version`, "version");
    cell(row, exposure.fix_by, `${id}-due`, "due");
    const state = exposure.exploited ? "exploited" : exposure.overdue ? "overdue" : "open";
    const stateText = document.createElement("span");
    stateText.className = `state ${state}`;
    stateText.textContent = state;
    cell(row, "", `${id}-state`).append(stateText);
    rows.append(row);
  }
  exposures.replaceChildren(rows);
  const count = data.exposures.length;
  status.textContent = data.has_more ? "Showing the first 50 exposures."
    : count === 0 ? "No open exposures match this filter."
    : `${count} open ${count === 1 ? "exposure" : "exposures"}`;
}

async function loadFleet(token, opening = false) {
  const requested = ++requestNumber;
  if (opening) fleet.hidden = true;
  error.hidden = true;
  refresh.disabled = true;
  fleet.setAttribute("aria-busy", "true");
  const query = new URLSearchParams({limit: "50"});
  if (ecosystem.value) query.set("ecosystem", ecosystem.value);
  try {
    const [summary, data] = await Promise.all([
      read("/summary", token, summaryFields),
      read(`/exposures?${query}`, token, ["fix_by"]),
    ]);
    if (requested !== requestNumber) return;
    for (const field of summaryFields) {
      byTestId(`summary-${field.replaceAll("_", "-")}`).textContent = summary[field];
    }
    showExposures(data);
    activeToken = token;
    fleet.hidden = false;
  } catch (failure) {
    if (requested !== requestNumber) return;
    activeToken = null;
    fleet.hidden = true;
    exposures.replaceChildren();
    for (const field of summaryFields) {
      byTestId(`summary-${field.replaceAll("_", "-")}`).textContent = "";
    }
    error.textContent = failure instanceof TypeError ? "The fleet could not be loaded. Try again." : failure.message;
    error.hidden = false;
  } finally {
    if (requested === requestNumber) {
      refresh.disabled = activeToken === null;
      fleet.removeAttribute("aria-busy");
    }
  }
}

access.addEventListener("submit", (event) => {
  event.preventDefault();
  loadFleet(byTestId("dashboard-token").value, true);
});
refresh.addEventListener("click", () => loadFleet(activeToken));
ecosystem.addEventListener("change", () => loadFleet(activeToken));
