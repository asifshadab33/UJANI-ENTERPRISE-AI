const MAX_SAFE_INTEGER = Number.MAX_SAFE_INTEGER;
const MAX_FUTURE_SKEW_MS = 30_000;
const VALID_STATUSES = new Set([
  "complete",
  "partial_response_budget",
  "disabled_by_policy",
  "unavailable",
  "not_supported"
]);
const VALID_EVIDENCE_SOURCES = new Set([
  "runtime_api",
  "os_api",
  "runtime_metadata",
  "signed_catalogue",
  "published_catalogue",
  "estimate",
  "unknown"
]);
const VALID_CONFIDENCE = new Set(["verified", "reported", "estimated", "unknown"]);
const VALID_FRESHNESS = new Set(["current", "stale", "unknown"]);

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function exactKeys(value, keys) {
  return isObject(value)
    && Object.keys(value).length === keys.length
    && keys.every((key) => Object.prototype.hasOwnProperty.call(value, key));
}
function integer(value, minimum, maximum = MAX_SAFE_INTEGER) {
  return Number.isSafeInteger(value) && value >= minimum && value <= maximum;
}
function nullableInteger(value, minimum, maximum = MAX_SAFE_INTEGER) {
  return value === null || integer(value, minimum, maximum);
}
function boundedText(value, minimum, maximum) {
  return typeof value === "string" && value.length >= minimum && value.length <= maximum;
}
function nullableText(value, maximum) {
  return value === null || boundedText(value, 0, maximum);
}
function safeReference(value, maximum = 128) {
  return boundedText(value, 1, maximum) && /^[A-Za-z0-9._:-]+$/.test(value);
}
function containsLocalPath(value) {
  if (typeof value !== "string") return false;
  if (value.toLowerCase().includes("file://")) return true;
  return value.split(/[\s=]+/).some((raw) => {
    const token = raw.replace(/^[\"'([{,;]+|[\"')\]},;]+$/g, "");
    return token.startsWith("/") || token.startsWith("~/")
      || token.startsWith("\\\\")
      || /^[A-Za-z]:[\\/]/.test(token);
  });
}
function safeDisplayText(value, minimum, maximum) {
  return boundedText(value, minimum, maximum) && !containsLocalPath(value);
}
function validEvidence(evidence, projectionGeneratedAt) {
  if (!exactKeys(evidence, ["source", "confidence", "observed_at_unix_ms", "freshness"])) return false;
  const observedAt = evidence.observed_at_unix_ms;
  return VALID_EVIDENCE_SOURCES.has(evidence.source)
    && VALID_CONFIDENCE.has(evidence.confidence)
    && VALID_FRESHNESS.has(evidence.freshness)
    && nullableInteger(observedAt, 1)
    && !(evidence.source === "unknown" && evidence.confidence === "verified")
    && !(evidence.freshness === "current" && observedAt === null)
    && (observedAt === null || observedAt <= projectionGeneratedAt + MAX_FUTURE_SKEW_MS);
}
function validCapabilities(value) {
  return Array.isArray(value)
    && value.length <= 64
    && value.every((item) => boundedText(item, 1, 64))
    && new Set(value).size === value.length;
}
function validPlatform(platform, generatedAt) {
  return exactKeys(platform, ["os", "architecture", "evidence"])
    && ["windows", "linux", "macos", "other", "unknown"].includes(platform.os)
    && safeDisplayText(platform.architecture, 1, 32)
    && validEvidence(platform.evidence, generatedAt);
}
function validHardware(hardware, generatedAt) {
  if (!exactKeys(hardware, ["cpu_threads", "memory_total_mb", "accelerators", "evidence"])
      || !nullableInteger(hardware.cpu_threads, 1, 4096)
      || !nullableInteger(hardware.memory_total_mb, 256, 4_194_304)
      || !Array.isArray(hardware.accelerators)
      || hardware.accelerators.length > 16
      || !validEvidence(hardware.evidence, generatedAt)) return false;
  return hardware.accelerators.every((accelerator) =>
    exactKeys(accelerator, ["kind", "memory_mb", "evidence"])
      && ["gpu", "npu", "other", "unknown"].includes(accelerator.kind)
      && nullableInteger(accelerator.memory_mb, 1, 4_194_304)
      && validEvidence(accelerator.evidence, generatedAt)
  );
}
function validRuntime(runtime, generatedAt) {
  return exactKeys(runtime, ["runtime_ref", "name", "version", "capabilities", "evidence"])
    && safeReference(runtime.runtime_ref)
    && safeDisplayText(runtime.name, 1, 128)
    && nullableText(runtime.version, 128)
    && validCapabilities(runtime.capabilities)
    && validEvidence(runtime.evidence, generatedAt);
}
function validModel(model, generatedAt) {
  return exactKeys(model, [
    "model_ref", "name", "version", "family", "runtime_ref", "capabilities",
    "estimated_ram_mb", "estimated_storage_mb", "evidence"
  ])
    && safeReference(model.model_ref)
    && safeDisplayText(model.name, 1, 256)
    && nullableText(model.version, 128)
    && nullableText(model.family, 128)
    && (model.runtime_ref === null || safeReference(model.runtime_ref))
    && validCapabilities(model.capabilities)
    && nullableInteger(model.estimated_ram_mb, 1, 4_194_304)
    && nullableInteger(model.estimated_storage_mb, 1, 4_194_304)
    && validEvidence(model.evidence, generatedAt);
}
function validDeviceRecord(record, generatedAt) {
  if (!exactKeys(record, [
    "device_ref", "inventory_generated_at_unix_ms", "platform", "hardware", "runtimes", "models"
  ])
      || !safeReference(record.device_ref)
      || !integer(record.inventory_generated_at_unix_ms, 1)
      || record.inventory_generated_at_unix_ms > generatedAt + MAX_FUTURE_SKEW_MS
      || !validPlatform(record.platform, generatedAt)
      || !validHardware(record.hardware, generatedAt)
      || !Array.isArray(record.runtimes) || record.runtimes.length > 16
      || !Array.isArray(record.models) || record.models.length > 512
      || !record.runtimes.every((runtime) => validRuntime(runtime, generatedAt))
      || !record.models.every((model) => validModel(model, generatedAt))) return false;
  const runtimeRefs = record.runtimes.map((runtime) => runtime.runtime_ref);
  const modelRefs = record.models.map((model) => model.model_ref);
  if (new Set(runtimeRefs).size !== runtimeRefs.length || new Set(modelRefs).size !== modelRefs.length) return false;
  const runtimeSet = new Set(runtimeRefs);
  return record.models.every((model) => model.runtime_ref === null || runtimeSet.has(model.runtime_ref));
}

/**
 * Validate the optional, versioned read-only projection before the console renders it.
 * The overview timestamp is the trusted snapshot time already checked by the caller.
 */
export function validateModelRuntimeInventoryV2Projection(projection, overviewGeneratedAtUnixMs) {
  if (!exactKeys(projection, [
    "projection_version", "status", "generated_at_unix_ms",
    "total_devices", "returned_devices", "total_models", "returned_models", "records"
  ])
      || projection.projection_version !== 1
      || !VALID_STATUSES.has(projection.status)
      || !integer(overviewGeneratedAtUnixMs, 1)
      || !integer(projection.generated_at_unix_ms, 1)
      || projection.generated_at_unix_ms > overviewGeneratedAtUnixMs + MAX_FUTURE_SKEW_MS
      || !integer(projection.total_devices, 0, 1_000_000)
      || !integer(projection.returned_devices, 0, 64)
      || !integer(projection.total_models, 0, 10_000_000)
      || !integer(projection.returned_models, 0, 512)
      || !Array.isArray(projection.records)
      || projection.records.length > 64
      || projection.returned_devices !== projection.records.length
      || projection.returned_devices > projection.total_devices
      || !projection.records.every((record) => validDeviceRecord(record, projection.generated_at_unix_ms))) return false;

  const returnedModelCount = projection.records.reduce((total, record) => total + record.models.length, 0);
  if (returnedModelCount !== projection.returned_models || returnedModelCount > projection.total_models) return false;
  if (projection.status === "complete") {
    if (projection.total_devices > 64 || projection.total_models > 512
        || projection.returned_devices !== projection.total_devices
        || projection.returned_models !== projection.total_models) return false;
  } else if (projection.status === "partial_response_budget") {
    if (projection.returned_devices === projection.total_devices
        && projection.returned_models === projection.total_models) return false;
  } else if (projection.records.length !== 0 || projection.returned_devices !== 0 || projection.returned_models !== 0) {
    return false;
  }

  const deviceRefs = projection.records.map((record) => record.device_ref);
  return new Set(deviceRefs).size === deviceRefs.length;
}
