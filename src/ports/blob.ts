export interface BlobObjectMeta {
  key: string;
  size: number;
  sha256Hex: string | null;
  contentType: string | null;
}

export interface BlobStore {
  putStream(input: {
    key: string;
    stream: ReadableStream<Uint8Array>;
    contentType: string;
    expectedSha256Hex?: string;
    maxBytes: number;
    contentLength?: number;
  }): Promise<BlobObjectMeta>;
  head(key: string): Promise<BlobObjectMeta | null>;
  getStream(key: string): Promise<{ body: ReadableStream<Uint8Array>; meta: BlobObjectMeta } | null>;
  delete(key: string): Promise<void>;
}
