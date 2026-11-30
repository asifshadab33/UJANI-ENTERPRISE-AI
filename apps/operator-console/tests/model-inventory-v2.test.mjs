import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";
import vm from "node:vm";
import { validateModelRuntimeInventoryV2Projection } from "../modelInventoryV2.js";

const fixture = JSON.parse(await readFile(
  new URL("../../../schemas/test-vectors/operator-model-runtime-inventory-v2-projection.json", import.meta.url),
  "utf8"
));
const NOW = 1_800_000_000_000;
const clone = (value) => JSON.parse(JSON.stringify(value));

function freshProjection() {
  const projection = clone(fixture);
  projection.generated_at_unix_ms = NOW;
  for (const record of projection.records) {
    record.inventory_generated_at_unix_ms = NOW - 1_000;
    const refreshEvidence = (evidence) => {
      evidence.observed_at_unix_ms = NOW - 1_000;
      evidence.freshness = "current";
    };
    refreshEvidence(record.platform.evidence);
    refreshEvidence(record.hardware.evidence);
    for (const accelerator of record.hardware.accelerators) refreshEvidence(accelerator.evidence);
    for (const runtime of record.runtimes) refreshEvidence(runtime.evidence);
    for (const model of record.models) refreshEvidence(model.evidence);
  }
  return projection;
}

test("accepts the bounded complete v2 projection with current evidence", () => {
  assert.equal(validateModelRuntimeInventoryV2Projection(freshProjection(), NOW), true);
});

test("keeps stale evidence stale instead of promoting it from a fresh projection envelope", () => {
  const projection = freshProjection();
  projection.records[0].models[0].evidence.observed_at_unix_ms = NOW - 86_400_000;
  projection.records[0].models[0].evidence.freshness = "stale";
  assert.equal(validateModelRuntimeInventoryV2Projection(projection, NOW), true);
});

test("rejects unknown fields that could carry paths, prompts or other private content", () => {
  const projection = freshProjection();
  projection.records[0].models[0].local_path = "/home/employee/model";
  assert.equal(validateModelRuntimeInventoryV2Projection(projection, NOW), false);
  const promptBearing = freshProjection();
  promptBearing.records[0].models[0].prompt = "private";
  assert.equal(validateModelRuntimeInventoryV2Projection(promptBearing, NOW), false);
});

test("rejects path-like model labels even when they occupy an otherwise permitted field", () => {
  const projection = freshProjection();
  projection.records[0].models[0].name = "/home/employee/models/private";
  assert.equal(validateModelRuntimeInventoryV2Projection(projection, NOW), false);
});

test("rejects duplicate references and model-to-runtime cross-device links", () => {
  const duplicateModel = freshProjection();
  duplicateModel.records[0].models.push(clone(duplicateModel.records[0].models[0]));
  duplicateModel.returned_models = 2;
  duplicateModel.total_models = 2;
  assert.equal(validateModelRuntimeInventoryV2Projection(duplicateModel, NOW), false);

  const missingRuntime = freshProjection();
  missingRuntime.records[0].models[0].runtime_ref = "not-installed-here";
  assert.equal(validateModelRuntimeInventoryV2Projection(missingRuntime, NOW), false);
});

test("rejects inconsistent counts, unsupported versions and future evidence", () => {
  const wrongCount = freshProjection();
  wrongCount.returned_models = 0;
  assert.equal(validateModelRuntimeInventoryV2Projection(wrongCount, NOW), false);

  const wrongVersion = freshProjection();
  wrongVersion.projection_version = 2;
  assert.equal(validateModelRuntimeInventoryV2Projection(wrongVersion, NOW), false);

  const futureEvidence = freshProjection();
  futureEvidence.records[0].models[0].evidence.observed_at_unix_ms = NOW + 60_000;
  assert.equal(validateModelRuntimeInventoryV2Projection(futureEvidence, NOW), false);
});

test("accepts explicit partial responses but rejects partial status with complete counts", () => {
  const partial = freshProjection();
  partial.status = "partial_response_budget";
  partial.total_devices = 2;
  partial.total_models = 3;
  assert.equal(validateModelRuntimeInventoryV2Projection(partial, NOW), true);

  const mislabeled = freshProjection();
  mislabeled.status = "partial_response_budget";
  assert.equal(validateModelRuntimeInventoryV2Projection(mislabeled, NOW), false);
});

test("non-success statuses cannot carry model/device rows", () => {
  const unavailable = freshProjection();
  unavailable.status = "unavailable";
  assert.equal(validateModelRuntimeInventoryV2Projection(unavailable, NOW), false);

  const emptyUnavailable = freshProjection();
  emptyUnavailable.status = "unavailable";
  emptyUnavailable.records = [];
  emptyUnavailable.returned_devices = 0;
  emptyUnavailable.returned_models = 0;
  assert.equal(validateModelRuntimeInventoryV2Projection(emptyUnavailable, NOW), true);
});

class FakeElement {
  constructor() {
    this.textContent = "";
    this.children = [];
    this.className = "";
    this.hidden = false;
    this.disabled = false;
    this.value = "";
    this.classList = { add() {}, remove() {} };
  }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = [...nodes]; }
  addEventListener() {}
}
function collectText(element) {
  return [element.textContent, ...element.children.map((child) => collectText(child))]
    .filter(Boolean).join(" ");
}

test("operator view renders optional v2 evidence as text and does not invent lease or compatibility data", async () => {
  const source = await readFile(new URL("../app.js", import.meta.url), "utf8");
  const appSource = source
    .replace(/^import \{ readBoundedJson as readBoundedCatalogueJson \} from "\.\/boundedJson\.js";\s*/mu, "")
    .replace(/^import \{ validateModelRuntimeInventoryV2Projection \} from "\.\/modelInventoryV2\.js";\s*/mu, "");
  const elements = new Map();
  const getElement = (id) => {
    if (!elements.has(id)) elements.set(id, new FakeElement());
    return elements.get(id);
  };
  const context = vm.createContext({
    document: {
      getElementById: getElement,
      createElement: () => new FakeElement(),
      addEventListener() {},
      hidden: false
    },
    window: { setTimeout: () => 1, clearTimeout() {}, addEventListener() {} },
    fetch: async (url) => {
      if (url === "./model-catalog.json") throw new Error("catalogue fixture unavailable");
      throw new Error("unexpected request");
    },
    AbortController,
    performance: { now: () => 1_000 },
    Date,
    console,
    validateModelRuntimeInventoryV2Projection
  });
  vm.runInContext(appSource, context);
  await new Promise((resolve) => setImmediate(resolve));
  vm.runInContext("setServerTimeAnchor(1800000000000)", context);
  context.projection = freshProjection();
  context.projection.records[0].models[0].name = "<model-label>";
  context.devices = [{
    device_id: "device-opaque-01",
    remaining_cpu_millis: 1500,
    remaining_memory_mb: 4096
  }];
  vm.runInContext("renderModelRuntimeInventoryV2(projection, devices)", context);
  const rendered = collectText(getElement("model-runtime-v2"));
  assert.match(rendered, /<model-label>/);
  assert.match(rendered, /Ollama/);
  assert.match(rendered, /Within total RAM estimate only/);
  assert.match(rendered, /1,500 mCPU/);
  assert.match(rendered, /4,096 MiB/);
  assert.doesNotMatch(rendered, /lease created|dispatch allowed|compatible/);

  vm.runInContext("renderModelRuntimeInventoryV2(null)", context);
  assert.match(collectText(getElement("model-runtime-v2")), /did not include the optional v2 projection/);
});
