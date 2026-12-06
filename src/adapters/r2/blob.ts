import { RelayError } from "../../domain/types";
import { isStorageEnabled, RelayEnv } from "../../env";
import type { BlobObjectMeta, BlobStore } from "../../ports/blob";

export function getOptionalBlobStore(env: Pick<RelayEnv, "RELAY_FILES" | "RELAY_STORAGE_MODE"> | undefined): BlobStore | null {
  if (!isStorageEnabled(env) || !env?.RELAY_FILES) return null;
  return new R2BlobStore(env.RELAY_FILES);
}

export function requireConfiguredBlobStore(
  env: Pick<RelayEnv, "RELAY_FILES" | "RELAY_STORAGE_MODE"> | undefined,
): BlobStore {
  const store = getOptionalBlobStore(env);
  if (!store) {
    throw new RelayError(
      "STORAGE_UNAVAILABLE",
      "Object storage is disabled or not configured (RELAY_STORAGE_MODE=disabled / missing RELAY_FILES).",
      503,
      false,
    );
  }
  return store;
}

function arrayBufferToHex(buf: ArrayBuffer | undefined): string | null {
  if (!buf) return null;
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export class R2BlobStore implements BlobStore {
  constructor(private readonly bucket: R2Bucket) {}

  async putStream(input: {
    key: string;
    stream: ReadableStream<Uint8Array>;
    contentType: string;
    expectedSha256Hex?: string;
    maxBytes: number;
    contentLength?: number;
  }): Promise<BlobObjectMeta> {
    if (input.contentLength !== undefined) {
      if (!Number.isInteger(input.contentLength) || input.contentLength < 0) {
        throw new RelayError("VALIDATION_ERROR", "Invalid Content-Length header.", 400);
      }
      if (input.contentLength > input.maxBytes) {
        throw new RelayError("VALIDATION_ERROR", `File exceeds max allowed size of ${input.maxBytes} bytes.`, 413);
      }
    }

    let bodyForR2: ReadableStream<Uint8Array> | Uint8Array;
    if (input.contentLength !== undefined) {
      // Zero-buffer streaming into R2 using Workers FixedLengthStream
      bodyForR2 = input.stream.pipeThrough(new FixedLengthStream(input.contentLength));
    } else {
      // Chunked upload without Content-Length: enforce bounded read up to maxBytes before R2 put
      const reader = input.stream.getReader();
      const chunks: Uint8Array[] = [];
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > input.maxBytes) {
          await reader.cancel();
          throw new RelayError("VALIDATION_ERROR", `File exceeds max allowed size of ${input.maxBytes} bytes.`, 413);
        }
        chunks.push(value);
      }
      const assembled = new Uint8Array(total);
      let offset = 0;
      for (const ch of chunks) {
        assembled.set(ch, offset);
        offset += ch.byteLength;
      }
      bodyForR2 = assembled;
    }

    try {
      const obj = await this.bucket.put(input.key, bodyForR2, {
        httpMetadata: { contentType: input.contentType },
        sha256: input.expectedSha256Hex,
      });
      if (!obj) {
        throw new RelayError("STORAGE_UNAVAILABLE", "R2 storage rejected upload.", 503, true);
      }
      return {
        key: obj.key,
        size: obj.size,
        sha256Hex: arrayBufferToHex(obj.checksums.sha256),
        contentType: obj.httpMetadata?.contentType ?? input.contentType,
      };
    } catch (err) {
      if (err instanceof RelayError) throw err;
      const msg = err instanceof Error ? err.message : String(err);
      const lower = msg.toLowerCase();
      if (
        lower.includes("checksum") ||
        lower.includes("sha256") ||
        lower.includes("sha-256") ||
        lower.includes("digest") ||
        lower.includes("mismatch")
      ) {
        throw new RelayError("VALIDATION_ERROR", "Uploaded file SHA-256 checksum mismatch.", 400);
      }
      throw new RelayError("STORAGE_UNAVAILABLE", `Object storage error: ${msg}`, 503, true);
    }
  }

  async head(key: string): Promise<BlobObjectMeta | null> {
    const obj = await this.bucket.head(key);
    if (!obj) return null;
    return {
      key: obj.key,
      size: obj.size,
      sha256Hex: arrayBufferToHex(obj.checksums.sha256),
      contentType: obj.httpMetadata?.contentType ?? null,
    };
  }

  async getStream(key: string): Promise<{ body: ReadableStream<Uint8Array>; meta: BlobObjectMeta } | null> {
    const obj = await this.bucket.get(key);
    if (!obj) return null;
    return {
      body: obj.body,
      meta: {
        key: obj.key,
        size: obj.size,
        sha256Hex: arrayBufferToHex(obj.checksums.sha256),
        contentType: obj.httpMetadata?.contentType ?? null,
      },
    };
  }

  async delete(key: string): Promise<void> {
    await this.bucket.delete(key);
  }
}
