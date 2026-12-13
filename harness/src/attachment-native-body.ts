import type { ImageContent } from "@oh-my-pi/pi-ai";

const MAX_NODES = 100000;
const MAX_DEPTH = 64;
const MAX_IMAGES = 128;
const MAX_IMAGE_BYTES = 4 * 1024 * 1024;
const MAX_UNIQUE_BYTES = 32 * 1024 * 1024;
const omitted = new Set(["tools", "parameters", "input_schema", "schema", "metadata", "client_metadata", "encrypted_content", "instructions", "text"]);
function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}
function inlineImage(mime: unknown, data: unknown): ImageContent {
  if (typeof mime !== "string" || !/^image\/(?:png|jpeg|webp|gif)$/i.test(mime) || typeof data !== "string" ||
      data.length > 4 * Math.ceil(MAX_IMAGE_BYTES / 3) ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(data)) {
    throw new Error("Native request contains an unsupported or oversized inline image");
  }
  return { type: "image", mimeType: mime.toLowerCase(), data };
}
function dataImage(value: unknown): ImageContent {
  const url = typeof value === "string" ? value : record(value) && typeof value.url === "string" ? value.url : undefined;
  const match = url === undefined ? null : /^data:(image\/(?:png|jpeg|webp|gif));base64,([A-Za-z0-9+/]*={0,2})$/i.exec(url);
  if (!match) throw new Error("External image URLs and opaque provider file references require separately admitted retrieval");
  return inlineImage(match[1], match[2]);
}

/** Inspect actual content blocks, never instruction strings or tool schemas. Shared history objects are legal; cycles are not. */
export function nativeAttachmentImages(body: Readonly<object>): ImageContent[] {
  if (!record(body)) throw new Error("Native attachment body must be a content object");
  const images: ImageContent[] = [];
  const ancestors = new WeakSet<object>();
  const unique = new Map<string, Set<string>>();
  let nodes = 0;
  let uniqueBytes = 0;
  const append = (image: ImageContent): void => {
    if (images.length >= MAX_IMAGES) throw new Error("Native request contains too many image blocks");
    const encodings = unique.get(image.mimeType) ?? new Set<string>();
    if (!encodings.has(image.data)) {
      uniqueBytes += image.data.length / 4 * 3 - (image.data.endsWith("==") ? 2 : image.data.endsWith("=") ? 1 : 0);
      if (uniqueBytes > MAX_UNIQUE_BYTES) throw new Error("Native request exceeds the aggregate image byte bound");
      encodings.add(image.data);
      unique.set(image.mimeType, encodings);
    }
    images.push(image);
  };
  const visit = (value: unknown, depth: number): void => {
    if (++nodes > MAX_NODES || depth > MAX_DEPTH) throw new Error("Native attachment traversal exceeds its structural bound");
    if (value === null || typeof value !== "object") return;
    if (ancestors.has(value)) throw new Error("Cyclic native attachment payload is not serializable");
    ancestors.add(value);
    try {
      if (Array.isArray(value)) {
        if (value.length > MAX_NODES) throw new Error("Native attachment array exceeds its bound");
        for (const item of value) visit(item, depth + 1);
        return;
      }
      if (!record(value)) return;
      if (value.type === "input_video" || value.type === "video_url") throw new Error("Raw video upload is not authorized; use an admitted contained preview or frame");
      if (value.type === "input_file" || record(value.fileData) || record(value.file_data)) throw new Error("Opaque or raw provider file uploads are not authorized by this attachment policy");
      if (value.type === "input_image" || value.type === "image_url") {
        if (value.file_id !== undefined) throw new Error("Opaque image file_id cannot be reviewed as source bytes");
        append(dataImage(value.image_url));
        return;
      }
      if (value.type === "image") {
        if (typeof value.mimeType === "string" && typeof value.data === "string") {
          const image = inlineImage(value.mimeType, value.data);
          if (value.url !== undefined) {
            const reference = dataImage(value.url);
            if (reference.mimeType !== image.mimeType || reference.data !== image.data) throw new Error("Image reference and inline bytes disagree");
          }
          append(image);
        } else if (record(value.source) && value.source.type === "base64") {
          append(inlineImage(value.source.media_type, value.source.data));
        } else throw new Error("Native image source is not verifiable inline bytes");
        return;
      }
      const inline = record(value.inlineData) ? value.inlineData : record(value.inline_data) ? value.inline_data : undefined;
      if (inline) {
        append(inlineImage(inline.mimeType ?? inline.mime_type, inline.data));
        return;
      }
      if (record(value.image) && record(value.image.source)) {
        const format = value.image.format;
        const source = value.image.source;
        if (typeof format !== "string" || !["png", "jpeg", "jpg", "gif", "webp"].includes(format)) throw new Error("Unsupported native image format");
        let data: string;
        if (typeof source.bytes === "string") data = source.bytes;
        else if (source.bytes instanceof Uint8Array && source.bytes.byteLength <= MAX_IMAGE_BYTES) data = Buffer.from(source.bytes).toString("base64");
        else throw new Error("Opaque native image storage references are not admitted");
        append(inlineImage(`image/${format === "jpg" ? "jpeg" : format}`, data));
        return;
      }
      for (const [key, child] of Object.entries(value)) if (!omitted.has(key) && child !== null && typeof child === "object") visit(child, depth + 1);
    } finally {
      ancestors.delete(value);
    }
  };
  for (const key of ["input", "messages", "contents"]) if (Array.isArray(body[key])) visit(body[key], 0);
  return images;
}
