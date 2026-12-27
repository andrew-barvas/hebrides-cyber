// A made-up JPEG and an in-memory file store, for the screenshot tests.

/** The parts of a JPEG that readJpeg looks at. `extra` adds one more part of that type, `holding` something. */
export function jpeg({ width = 800, height = 600, extra, holding = "something else", frame = 0xc0, padding = 16 }: { width?: number; height?: number; extra?: number; holding?: string; frame?: number; padding?: number } = {}): Buffer {
  const part = (type: number, body: Buffer) => Buffer.concat([Buffer.from([0xff, type, (body.length + 2) >> 8, (body.length + 2) & 255]), body]);
  const size = Buffer.from([8, height >> 8, height & 255, width >> 8, width & 255, 1, 1, 0x11, 0]);
  return Buffer.concat([
    Buffer.from([0xff, 0xd8]),
    part(0xe0, Buffer.from("JFIF\0\x01\x01\0\0\x01\0\x01\0\0", "latin1")),
    ...(extra ? [part(extra, Buffer.from(holding, "latin1"))] : []),
    part(frame, size),
    part(0xda, Buffer.from([1, 1, 0, 0, 63, 0])),
    Buffer.alloc(padding, 0x55),
    Buffer.from([0xff, 0xd9]),
  ]);
}

export const jpegDataUrl = (bytes = jpeg()) => `data:image/jpeg;base64,${bytes.toString("base64")}`;

export function fakeBucket() {
  const objects = new Map<string, Buffer>();
  const buckets: unknown[] = [];
  const bucket = {
    objects,
    buckets,
    failing: null as string | null,
    storage: {
      createBucket: async (...args: unknown[]) => (buckets.push(args), { error: null }),
      from: () => ({
        upload: async (key: string, data: Buffer) => (bucket.failing ? { error: { message: bucket.failing } } : (objects.set(key, Buffer.from(data)), { error: null })),
        download: async (key: string) => {
          if (bucket.failing) return { data: null, error: { message: bucket.failing } };
          const found = objects.get(key);
          return found ? { data: new Blob([new Uint8Array(found)]), error: null } : { data: null, error: { message: "Object not found", statusCode: "404" } };
        },
        remove: async (keys: string[]) => {
          if (bucket.failing) return { data: null, error: { message: bucket.failing } };
          keys.forEach((k) => objects.delete(k));
          return { data: [], error: null };
        },
      }),
    },
  };
  return bucket;
}
