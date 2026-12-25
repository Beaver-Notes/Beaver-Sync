"use strict";

/**
 * services/r2.js
 *
 * S3-compatible object storage client. In production it defaults
 * to Cloudflare R2; in local or self-hosted non-production environments
 * it defaults to SeaweedFS.
 *
 * Supported storage backends:
 *   - cloudflare-r2
 *   - seaweedfs
 *   - custom (any S3-compatible endpoint)
 *
 * Object key structure:
 *   <userId>/commits/<commitId>.json   - encrypted commit blobs
 *   <userId>/assets/<assetKey>         - encrypted images/files
 *   <userId>/snapshot.json             - latest compaction snapshot
 */

const {
  S3Client,
  PutObjectCommand,
  GetObjectCommand,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  CreateBucketCommand,
  HeadBucketCommand,
} = require("@aws-sdk/client-s3");

const { getSignedUrl } = require("@aws-sdk/s3-request-presigner");

function firstDefined(...values) {
  return values.find(
    (value) => value !== undefined && value !== null && value !== "",
  );
}

function parseBoolean(value, fallback = false) {
  if (value === undefined || value === null || value === "") {
    return fallback;
  }

  return String(value).toLowerCase() === "true";
}

function resolveStorageConfig() {
  const provider = String(
    process.env.STORAGE_BACKEND ??
      (process.env.NODE_ENV === "production" ? "cloudflare-r2" : "seaweedfs"),
  ).toLowerCase();

  const usingSeaweedfs = provider === "seaweedfs";
  const endpoint = firstDefined(
    process.env.STORAGE_ENDPOINT,
    process.env.R2_ENDPOINT,
    usingSeaweedfs ? process.env.SEAWEEDFS_ENDPOINT : undefined,
    usingSeaweedfs ? "http://seaweedfs:9000" : undefined,
  );
  const region = firstDefined(
    process.env.STORAGE_REGION,
    process.env.R2_REGION,
    usingSeaweedfs ? "us-east-1" : "auto",
  );
  const bucket = firstDefined(
    process.env.STORAGE_BUCKET_NAME,
    process.env.R2_BUCKET_NAME,
    usingSeaweedfs ? process.env.SEAWEEDFS_BUCKET_NAME : undefined,
    usingSeaweedfs ? "beaver-sync" : undefined,
  );
  const accessKeyId = firstDefined(
    process.env.STORAGE_ACCESS_KEY_ID,
    process.env.R2_ACCESS_KEY_ID,
    usingSeaweedfs ? process.env.SEAWEEDFS_ACCESS_KEY_ID : undefined,
    usingSeaweedfs ? "beaver" : undefined,
  );
  const secretAccessKey = firstDefined(
    process.env.STORAGE_SECRET_ACCESS_KEY,
    process.env.R2_SECRET_ACCESS_KEY,
    usingSeaweedfs ? process.env.SEAWEEDFS_SECRET_ACCESS_KEY : undefined,
    usingSeaweedfs ? "beaver-dev-secret" : undefined,
  );
  const forcePathStyle = parseBoolean(
    firstDefined(
      process.env.STORAGE_FORCE_PATH_STYLE,
      usingSeaweedfs ? "true" : "false",
    ),
    usingSeaweedfs,
  );

  if (!endpoint || !bucket || !accessKeyId || !secretAccessKey) {
    throw new Error(
      "Storage client is missing endpoint, bucket, or credentials configuration.",
    );
  }

  return {
    provider,
    endpoint,
    region,
    bucket,
    accessKeyId,
    secretAccessKey,
    forcePathStyle,
  };
}

const storageConfig = resolveStorageConfig();

// Build the client once - it's safe to share across requests
const r2 = new S3Client({
  region: storageConfig.region,
  endpoint: storageConfig.endpoint,
  forcePathStyle: storageConfig.forcePathStyle,
  // The SDK's default CRC32 request checksum gets signed into presigned URLs
  // as `x-amz-sdk-checksum-crc32` over an EMPTY body, and CRC32 lands in
  // SignedHeaders. A client PUTting real bytes then fails the signature check
  // and object storage answers 403 — which is a presigned-URL failure wearing
  // an auth-failure's clothes. "WHEN_REQUIRED" only checksums when the bucket
  // demands it, so the signature covers the body the client actually sends.
  requestChecksumCalculation: "WHEN_REQUIRED",
  // The response side has the same shape and the opposite effect: the default
  // adds `x-amz-checksum-mode=ENABLED` to a GetObject request, which lands in
  // the canonical query string of every presigned download URL. S3-compatible
  // stores that do not know the parameter (SeaweedFS) leave it out of their own
  // canonical query and answer `SignatureDoesNotMatch` — measured on this stack
  // for an object that exists and streams fine, so every presigned snapshot
  // download failed with a 403 that reads as "forbidden" in the client log.
  responseChecksumValidation: "WHEN_REQUIRED",
  credentials: {
    accessKeyId: storageConfig.accessKeyId,
    secretAccessKey: storageConfig.secretAccessKey,
  },
});

// Public-facing S3 client for presigned URLs (used by the browser).
// In Docker, STORAGE_ENDPOINT is "http://seaweedfs:9000" (internal) but
// clients need "http://localhost:9000" (external). STORAGE_PUBLIC_ENDPOINT
// overrides the endpoint used only in presigned URL generation.
const publicEndpoint = process.env.STORAGE_PUBLIC_ENDPOINT || storageConfig.endpoint;
const r2Public = publicEndpoint !== storageConfig.endpoint
  ? new S3Client({
      region: storageConfig.region,
      endpoint: publicEndpoint,
      forcePathStyle: storageConfig.forcePathStyle,
      // See the note on the internal client above: the default CRC32 checksum
      // is what made every presigned URL fail with a 403 on upload.
      requestChecksumCalculation: "WHEN_REQUIRED",
      // …and `x-amz-checksum-mode` is what made every presigned download fail
      // the same way.
      responseChecksumValidation: "WHEN_REQUIRED",
      credentials: {
        accessKeyId: storageConfig.accessKeyId,
        secretAccessKey: storageConfig.secretAccessKey,
      },
    })
  : r2;

const BUCKET = storageConfig.bucket;

/**
 * Ensure the storage bucket exists, creating it if necessary.
 * Called once at startup to prevent 502 errors from missing buckets.
 */
async function ensureBucket() {
  try {
    await r2.send(new HeadBucketCommand({ Bucket: BUCKET }));
  } catch (err) {
    if (err.name === 'NotFound' || err.$metadata?.httpStatusCode === 404) {
      try {
        await r2.send(new CreateBucketCommand({ Bucket: BUCKET }));
        console.log(`[r2] Created bucket: ${BUCKET}`);
      } catch (createErr) {
        if (createErr.name === 'BucketAlreadyOwnedByYou' || createErr.$metadata?.httpStatusCode === 409) {
          console.log(`[r2] Bucket already exists: ${BUCKET}`);
        } else {
          console.error(`[r2] Failed to create bucket ${BUCKET}:`, createErr.message);
        }
      }
    } else {
      console.error(`[r2] Failed to check bucket ${BUCKET}:`, err.message);
    }
  }
}

// Low-level helpers
/**
 * Upload data to object storage.
 * @param {string} key - Object key (path in the bucket)
 * @param {Buffer|string} body - Data to store
 * @param {string} [contentType] - MIME type
 */
async function put(
  key,
  body,
  contentType = "application/octet-stream",
  options = {},
) {
  const command = new PutObjectCommand({
    Bucket: BUCKET,
    Key: key,
    Body: body,
    ContentType: contentType,
    // Prevent any caching of encrypted blobs by intermediaries
    CacheControl: "no-store",
  });
  if (options.ifNoneMatch) {
    command.input.IfNoneMatch = "*";
  }
  const len = body?.length ?? 0;
  console.log(`[r2] PUT ${key} ${len}B`);
  await r2.send(command);
}

/**
 * Download data from object storage as a Buffer.
 * Returns null if the object doesn't exist (404).
 */
async function get(key) {
  try {
    const res = await r2.send(
      new GetObjectCommand({
        Bucket: BUCKET,
        Key: key,
      }),
    );

    // The SDK returns a readable stream - collect it into a Buffer
    const chunks = [];
    for await (const chunk of res.Body) {
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  } catch (err) {
    if (err.name === "NoSuchKey" || err.$metadata?.httpStatusCode === 404) {
      return null;
    }
    throw err;
  }
}

/**
 * Download data from object storage as a readable stream.
 * Returns null if the object doesn't exist (404).
 */
async function getStream(key) {
  try {
    const res = await r2.send(
      new GetObjectCommand({
        Bucket: BUCKET,
        Key: key,
      }),
    );
    return res.Body;
  } catch (err) {
    if (err.name === "NoSuchKey" || err.$metadata?.httpStatusCode === 404) {
      return null;
    }
    throw err;
  }
}

/**
 * Delete an object from storage.
 */
async function del(key) {
  await r2.send(
    new DeleteObjectCommand({
      Bucket: BUCKET,
      Key: key,
    }),
  );
}

async function delMany(keys) {
  if (!keys || keys.length === 0) return { deleted: 0, failed: 0 };
  let totalDeleted = 0;
  let totalFailed = 0;
  for (let i = 0; i < keys.length; i += 1000) {
    const chunk = keys.slice(i, i + 1000).map((k) => ({ Key: k }));
    try {
      const res = await r2.send(
        new DeleteObjectsCommand({
          Bucket: BUCKET,
          Delete: { Objects: chunk, Quiet: false },
        }),
      );
      totalDeleted += res.Deleted?.length ?? 0;
      const errors = res.Errors ?? [];
      if (errors.length) {
        totalFailed += errors.length;
        console.warn(`[r2] delMany batch had ${errors.length} errors`);
      }
    } catch (err) {
      console.warn('[r2] delMany batch failed, falling back per-object:', err?.message);
      for (const e of chunk) {
        try {
          await r2.send(new DeleteObjectCommand({ Bucket: BUCKET, Key: e.Key }));
          totalDeleted++;
        } catch (objErr) {
          totalFailed++;
          console.warn(`[r2] failed to delete ${e.Key}:`, objErr?.message);
        }
      }
    }
  }
  return { deleted: totalDeleted, failed: totalFailed };
}

/**
 * List all objects under a given prefix with their metadata.
 * Returns an array of `{ key, lastModified, size }` (empty if none found).
 * Asset GC needs `lastModified` to enforce its grace period; `listKeys`
 * (keys only) remains for callers that do not.
 */
async function listObjects(prefix) {
  const objects = [];
  let continuationToken;

  do {
    const cmd = new ListObjectsV2Command({
      Bucket: BUCKET,
      Prefix: prefix,
      ContinuationToken: continuationToken,
    });
    const res = await r2.send(cmd);
    if (res.Contents) {
      for (const obj of res.Contents) {
        if (obj.Key) {
          objects.push({
            key: obj.Key,
            lastModified: obj.LastModified ?? null,
            size: obj.Size ?? 0,
          });
        }
      }
    }
    continuationToken = res.NextContinuationToken;
  } while (continuationToken);

  return objects;
}

/**
 * List all object keys under a given prefix.
 * Returns an array of key strings (empty if none found).
 */
async function listKeys(prefix) {
  const objects = await listObjects(prefix);
  return objects.map((o) => o.key);
}

/**
 * Check if an object exists and get its size in bytes.
 * Returns null if not found.
 */
async function stat(key) {
  try {
    const res = await r2.send(
      new HeadObjectCommand({
        Bucket: BUCKET,
        Key: key,
      }),
    );
    return { sizeBytes: res.ContentLength ?? 0 };
  } catch (err) {
    // Only a genuine "not found" is "absent". Any other error (auth, network,
    // 5xx) must propagate so callers can return 503 instead of a false 404.
    if (err.name === 'NoSuchKey' || err.name === 'NotFound' || err.$metadata?.httpStatusCode === 404) {
      return null;
    }
    throw err;
  }
}

/**
 * Generate a short-lived pre-signed URL for direct client download.
 */
async function presignGet(key, expiresInSeconds = 300) {
  const cmd = new GetObjectCommand({ Bucket: BUCKET, Key: key });
  return getSignedUrl(r2Public, cmd, { expiresIn: expiresInSeconds });
}

/**
 * Generate a pre-signed URL for direct client upload.
 */
async function presignPut(key, contentType, expiresInSeconds = 300, contentLength = null) {
  const input = {
    Bucket: BUCKET,
    Key: key,
    ContentType: contentType,
  };
  // Signing content-length makes the presigned PUT accept exactly this many
  // bytes: an uploader cannot declare a tiny size for quota and then PUT 100 MB
  // directly to R2. Callers that need an arbitrary size omit it.
  if (Number.isFinite(contentLength) && contentLength > 0) {
    input.ContentLength = Math.floor(contentLength);
  }
  const cmd = new PutObjectCommand(input);
  return getSignedUrl(r2Public, cmd, { expiresIn: expiresInSeconds });
}

// High-level helpers (keyed by userId)
const commitKey = (userId, commitId) => `${userId}/commits/${commitId}.json`;
const assetKey = (userId, assetKey) => `${userId}/assets/${assetKey}`;
// Workspace-shared asset prefix: one object per asset for all members instead
// of one copy per uploading account (`<userId>/assets/...`). The flat asset
// key embeds the workspace id, so every member derives the same location.
const sharedAssetKey = (workspaceId, assetKey) => `ws-assets/${workspaceId}/${assetKey}`;
const snapshotKey = (userId) => `${userId}/snapshot.json`;
const exportKey = (userId, id) => `${userId}/export-${id}.zip`;

module.exports = {
  put,
  get,
  getStream,
  del,
  delMany,
  listKeys,
  listObjects,
  stat,
  presignGet,
  presignPut,
  commitKey,
  assetKey,
  sharedAssetKey,
  snapshotKey,
  exportKey,
  storageConfig,
  ensureBucket,
};
