import { createHash } from "node:crypto";
import { parseVideoSelector, type VideoMetadata } from "@oh-my-pi/pi-coding-agent/utils/video";

export const WORKSPACE_VIDEO_INPUT_BYTES = 128 * 1024 * 1024;
export const WORKSPACE_VIDEO_PREVIEW_BYTES = 4 * 1024 * 1024;
export const WORKSPACE_VIDEO_OPERATION_MS = 45_000;
export const WORKSPACE_VIDEO_FRAME_LIMIT = 120_000;
export const WORKSPACE_VIDEO_IMAGE_PIXELS = 24_000_000;

export interface WorkspaceVideoRequest {
  operation: "video";
  path: string;
  maxBytes: number;
  selector?: string;
}
export interface WorkspaceVideoResult {
  kind: "video";
  path: string;
  bytes: number;
  sha256: string;
  metadata: VideoMetadata;
  selector: string | null;
  frames: number;
  columns: number;
  rows: number;
  sampleTimesSec: number[];
  preview: {
    mimeType: "image/png";
    data: string;
    bytes: number;
    sha256: string;
    width: number;
    height: number;
  };
}
function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
export function relativeVideoPath(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= 8192 &&
    !value.startsWith("/") && !/[\x00-\x1f\x7f\\]/.test(value) &&
    !value.includes("://") && value.split("/").every(part => part !== "" && part !== "." && part !== "..");
}
export function validWorkspaceVideoRequest(value: unknown): value is WorkspaceVideoRequest {
  if (!record(value) || value.operation !== "video" || !relativeVideoPath(value.path) ||
      !Number.isSafeInteger(value.maxBytes) || Number(value.maxBytes) < 1 || Number(value.maxBytes) > WORKSPACE_VIDEO_INPUT_BYTES) return false;
  if (value.selector === undefined) return true;
  if (typeof value.selector !== "string" || value.selector.length > 64 || /[\x00-\x20\x7f]/.test(value.selector)) return false;
  const selector = parseVideoSelector(value.selector);
  return selector !== null && (selector.kind === "frame"
    ? selector.frame >= 0 && selector.frame < WORKSPACE_VIDEO_FRAME_LIMIT
    : Number.isFinite(selector.seconds) && selector.seconds >= 0 && selector.seconds <= 86400);
}
function finiteOptional(value: unknown, min: number, max: number): boolean {
  return value === undefined || typeof value === "number" && Number.isFinite(value) && value >= min && value <= max;
}
function wordOptional(value: unknown): boolean {
  return value === undefined || typeof value === "string" && value.length > 0 && value.length <= 128 && /^[a-zA-Z0-9_+.,-]+$/.test(value);
}
export function validWorkspaceVideoResult(value: unknown, request: WorkspaceVideoRequest): value is WorkspaceVideoResult {
  if (!validWorkspaceVideoRequest(request) || !record(value) || value.kind !== "video" || !relativeVideoPath(value.path) ||
      !Number.isSafeInteger(value.bytes) || Number(value.bytes) < 1 || Number(value.bytes) > request.maxBytes ||
      typeof value.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(value.sha256) ||
      value.selector !== (request.selector ?? null) || !record(value.metadata) || !record(value.preview) || !Array.isArray(value.sampleTimesSec)) return false;
  const metadata = value.metadata;
  if (!finiteOptional(metadata.durationSec, 0, 365 * 86400) || !finiteOptional(metadata.width, 1, WORKSPACE_VIDEO_IMAGE_PIXELS) ||
      !finiteOptional(metadata.height, 1, WORKSPACE_VIDEO_IMAGE_PIXELS) || !finiteOptional(metadata.fps, Number.MIN_VALUE, 100000) ||
      !wordOptional(metadata.videoCodec) || !wordOptional(metadata.audioCodec) || !wordOptional(metadata.formatName)) return false;
  if (typeof metadata.width === "number" && typeof metadata.height === "number" && metadata.width * metadata.height > WORKSPACE_VIDEO_IMAGE_PIXELS) return false;
  if (!Number.isSafeInteger(value.frames) || Number(value.frames) < 1 || Number(value.frames) > 6 ||
      !Number.isSafeInteger(value.columns) || !Number.isSafeInteger(value.rows)) return false;
  if (request.selector === undefined) {
    if (value.columns !== 3 || value.rows !== 2 || value.sampleTimesSec.length !== value.frames) return false;
  } else {
    const selector = parseVideoSelector(request.selector);
    if (!selector || value.frames !== 1 || value.columns !== 1 || value.rows !== 1 ||
        value.sampleTimesSec.length !== (selector.kind === "time" ? 1 : 0)) return false;
    if (selector.kind === "time" && value.sampleTimesSec[0] !== selector.seconds) return false;
  }
  if (!value.sampleTimesSec.every(time => typeof time === "number" && Number.isFinite(time) && time >= 0 && time <= 365 * 86400)) return false;
  const preview = value.preview;
  if (preview.mimeType !== "image/png" || !Number.isSafeInteger(preview.bytes) || Number(preview.bytes) < 24 ||
      Number(preview.bytes) > WORKSPACE_VIDEO_PREVIEW_BYTES || typeof preview.sha256 !== "string" || !/^[a-f0-9]{64}$/.test(preview.sha256) ||
      typeof preview.data !== "string" || preview.data.length !== 4 * Math.ceil(Number(preview.bytes) / 3) ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(preview.data) ||
      !Number.isSafeInteger(preview.width) || !Number.isSafeInteger(preview.height) || Number(preview.width) < 1 || Number(preview.height) < 1 ||
      Number(preview.width) * Number(preview.height) > WORKSPACE_VIDEO_IMAGE_PIXELS) return false;
  const bytes = Buffer.from(preview.data, "base64");
  return bytes.length === preview.bytes && createHash("sha256").update(bytes).digest("hex") === preview.sha256 &&
    bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10])) &&
    bytes.readUInt32BE(16) === preview.width && bytes.readUInt32BE(20) === preview.height;
}
