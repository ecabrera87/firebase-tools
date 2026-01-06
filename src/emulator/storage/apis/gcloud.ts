import { Router } from "express";
import { Emulators } from "../../types";
import {
  CloudStorageObjectAccessControlMetadata,
  CloudStorageObjectMetadata,
  IncomingMetadata,
  StoredFileMetadata,
} from "../metadata";
import { sendFileBytes } from "./shared";
import { EmulatorRegistry } from "../../registry";
import { StorageEmulator } from "../index";
import { EmulatorLogger } from "../../emulatorLogger";
import { GetObjectResponse, ListObjectsResponse } from "../files";
import type { Request, Response } from "express";
import { parseObjectUploadMultipartRequest } from "../multipart";
import { Upload, UploadNotActiveError } from "../upload";
import { ForbiddenError, NotFoundError } from "../errors";
import { reqBodyToBuffer } from "../../shared/request";
import type { Query } from "express-serve-static-core";
import {
  signedUrlManager,
  SignedUrlMethod,
  MAX_EXPIRES_IN_SECONDS,
  MIN_EXPIRES_IN_SECONDS,
} from "../signed-urls";

/**
 * Result of signed URL validation.
 */
interface SignedUrlAuthResult {
  /** true if valid signed URL, false if invalid, null if not a signed URL request */
  authorized: boolean | null;
  /** Error message if authorized is false */
  error?: string;
  /** Content type from the token (for PUT validation) */
  contentType?: string;
}

/**
 * Validates signed URL authorization for a request.
 *
 * @param req Express request object
 * @param bucketId the bucket being accessed
 * @param objectId the decoded object path being accessed
 * @param method the HTTP method being used
 * @return authorization result
 */
function validateSignedUrlAuth(
  req: Request,
  bucketId: string,
  objectId: string,
  method: string,
): SignedUrlAuthResult {
  const query = req.query as Record<string, unknown>;

  // Check if this is a signed URL request
  if (!signedUrlManager.isSignedUrlRequest(query)) {
    return { authorized: null }; // Not a signed URL, use normal auth
  }

  const signature = query["X-Goog-Signature"] as string | undefined;
  const token = signedUrlManager.extractToken(signature);

  if (!token) {
    return { authorized: false, error: "Invalid signature format" };
  }

  const validation = signedUrlManager.validateToken(token, bucketId, objectId, method);

  if (!validation.valid) {
    return { authorized: false, error: validation.error };
  }

  return {
    authorized: true,
    contentType: validation.token?.contentType,
  };
}

export function createCloudEndpoints(emulator: StorageEmulator): Router {
  // eslint-disable-next-line new-cap
  const gcloudStorageAPI = Router();
  // Use Admin StorageLayer to ensure Firebase Rules validation is skipped.
  const { adminStorageLayer, uploadService } = emulator;

  // Debug statements
  if (process.env.STORAGE_EMULATOR_DEBUG) {
    gcloudStorageAPI.use((req, res, next) => {
      console.log("--------------INCOMING GCS REQUEST--------------");
      console.log(`${req.method.toUpperCase()} ${req.path}`);
      console.log("-- query:");
      console.log(JSON.stringify(req.query, undefined, 2));
      console.log("-- headers:");
      console.log(JSON.stringify(req.headers, undefined, 2));
      console.log("-- body:");

      if (req.body instanceof Buffer) {
        console.log(`Buffer of ${req.body.length}`);
      } else if (req.body) {
        console.log(req.body);
      } else {
        console.log("Empty body (could be stream)");
      }

      const resJson = res.json.bind(res);
      res.json = (...args: any[]) => {
        console.log("-- response:");
        args.forEach((data) => console.log(JSON.stringify(data, undefined, 2)));

        return resJson.call(res, ...args);
      };

      const resSendStatus = res.sendStatus.bind(res);
      res.sendStatus = (status) => {
        console.log("-- response status:");
        console.log(status);

        return resSendStatus.call(res, status);
      };

      const resStatus = res.status.bind(res);
      res.status = (status) => {
        console.log("-- response status:");
        console.log(status);

        return resStatus.call(res, status);
      };

      next();
    });
  }

  // Automatically create a bucket for any route which uses a bucket
  gcloudStorageAPI.use(/.*\/b\/(.+?)\/.*/, (req, res, next) => {
    adminStorageLayer.createBucket(req.params[0]);
    next();
  });

  gcloudStorageAPI.get("/b", async (req, res) => {
    res.json({
      kind: "storage#buckets",
      items: await adminStorageLayer.listBuckets(),
    });
  });

  gcloudStorageAPI.get(
    [
      "/b/:bucketId/o/:objectId",
      "/download/storage/v1/b/:bucketId/o/:objectId",
      "/storage/v1/b/:bucketId/o/:objectId",
    ],
    async (req, res) => {
      const decodedObjectId = decodeURIComponent(req.params.objectId);

      // Check for signed URL authorization
      const signedAuth = validateSignedUrlAuth(req, req.params.bucketId, decodedObjectId, "GET");
      if (signedAuth.authorized === false) {
        return res.status(403).json({
          error: { code: 403, message: signedAuth.error },
        });
      }

      let getObjectResponse: GetObjectResponse;
      try {
        getObjectResponse = await adminStorageLayer.getObject({
          bucketId: req.params.bucketId,
          decodedObjectId: decodedObjectId,
        });
      } catch (err) {
        if (err instanceof NotFoundError) {
          return sendObjectNotFound(req, res);
        }
        if (err instanceof ForbiddenError) {
          return res.sendStatus(403);
        }
        throw err;
      }

      if (req.query.alt === "media") {
        return sendFileBytes(getObjectResponse.metadata, getObjectResponse.data, req, res);
      }
      return res.json(new CloudStorageObjectMetadata(getObjectResponse.metadata));
    },
  );

  gcloudStorageAPI.patch("/b/:bucketId/o/:objectId", async (req, res) => {
    let updatedMetadata: StoredFileMetadata;
    try {
      updatedMetadata = await adminStorageLayer.updateObjectMetadata({
        bucketId: req.params.bucketId,
        decodedObjectId: req.params.objectId,
        metadata: req.body as IncomingMetadata,
      });
    } catch (err) {
      if (err instanceof NotFoundError) {
        return sendObjectNotFound(req, res);
      }
      if (err instanceof ForbiddenError) {
        return res.sendStatus(403);
      }
      throw err;
    }
    return res.json(new CloudStorageObjectMetadata(updatedMetadata));
  });

  gcloudStorageAPI.get(["/b/:bucketId/o", "/storage/v1/b/:bucketId/o"], async (req, res) => {
    let listResponse: ListObjectsResponse;
    // TODO validate that all query params are single strings and are not repeated.
    try {
      listResponse = await adminStorageLayer.listObjects({
        bucketId: req.params.bucketId,
        prefix: req.query.prefix ? req.query.prefix.toString() : "",
        delimiter: req.query.delimiter ? req.query.delimiter.toString() : "",
        pageToken: req.query.pageToken ? req.query.pageToken.toString() : undefined,
        maxResults: req.query.maxResults ? +req.query.maxResults.toString() : undefined,
        authorization: req.header("authorization"),
      });
    } catch (err) {
      if (err instanceof ForbiddenError) {
        return res.sendStatus(403);
      }
      throw err;
    }
    return res.status(200).json({
      kind: "storage#objects",
      nextPageToken: listResponse.nextPageToken,
      prefixes: listResponse.prefixes,
      items: listResponse.items?.map((item) => new CloudStorageObjectMetadata(item)),
    });
  });

  gcloudStorageAPI.delete(
    ["/b/:bucketId/o/:objectId", "/storage/v1/b/:bucketId/o/:objectId"],
    async (req, res) => {
      const decodedObjectId = decodeURIComponent(req.params.objectId);

      // Check for signed URL authorization
      const signedAuth = validateSignedUrlAuth(req, req.params.bucketId, decodedObjectId, "DELETE");
      if (signedAuth.authorized === false) {
        return res.status(403).json({
          error: { code: 403, message: signedAuth.error },
        });
      }

      try {
        await adminStorageLayer.deleteObject({
          bucketId: req.params.bucketId,
          decodedObjectId: decodedObjectId,
        });
      } catch (err) {
        if (err instanceof NotFoundError) {
          return sendObjectNotFound(req, res);
        }
        if (err instanceof ForbiddenError) {
          return res.sendStatus(403);
        }
        throw err;
      }
      return res.sendStatus(204);
    },
  );

  /**
   * PUT /storage/v1/b/:bucketId/o/:objectId
   *
   * Handle direct uploads via signed URLs.
   * This endpoint allows uploading files using a signed URL with PUT method.
   */
  gcloudStorageAPI.put(
    ["/b/:bucketId/o/:objectId", "/storage/v1/b/:bucketId/o/:objectId"],
    async (req, res) => {
      const decodedObjectId = decodeURIComponent(req.params.objectId);

      // Check for signed URL authorization
      const signedAuth = validateSignedUrlAuth(req, req.params.bucketId, decodedObjectId, "PUT");

      // This endpoint only handles signed URL uploads
      if (signedAuth.authorized === null) {
        // Not a signed URL request, fall through to 501 (not implemented for direct PUT)
        return res.status(400).json({
          error: {
            code: 400,
            message: "Direct PUT uploads require a signed URL. Use POST for regular uploads.",
          },
        });
      }

      if (signedAuth.authorized === false) {
        return res.status(403).json({
          error: { code: 403, message: signedAuth.error },
        });
      }

      // Validate content-type if specified in the token
      const requestContentType = req.header("content-type");
      if (signedAuth.contentType && requestContentType !== signedAuth.contentType) {
        return res.status(400).json({
          error: {
            code: 400,
            message: `Content-Type mismatch. Expected: ${signedAuth.contentType}, Got: ${requestContentType}`,
          },
        });
      }

      // Upload the object
      const upload = uploadService.mediaUpload({
        bucketId: req.params.bucketId,
        objectId: decodedObjectId,
        dataRaw: await reqBodyToBuffer(req),
        authorization: "Bearer owner", // Signed URL already validated
      });

      let metadata: StoredFileMetadata;
      try {
        metadata = await adminStorageLayer.uploadObject(upload);
      } catch (err) {
        if (err instanceof ForbiddenError) {
          return res.sendStatus(403);
        }
        throw err;
      }
      return res.json(new CloudStorageObjectMetadata(metadata));
    },
  );

  gcloudStorageAPI.put("/upload/storage/v1/b/:bucketId/o", async (req, res) => {
    if (!req.query.upload_id) {
      res.sendStatus(400);
      return;
    }

    const uploadId = req.query.upload_id.toString();
    let upload: Upload;
    try {
      uploadService.continueResumableUpload(uploadId, await reqBodyToBuffer(req));
      upload = uploadService.finalizeResumableUpload(uploadId);
    } catch (err) {
      if (err instanceof NotFoundError) {
        return res.sendStatus(404);
      } else if (err instanceof UploadNotActiveError) {
        return res.sendStatus(400);
      }
      throw err;
    }

    let metadata: StoredFileMetadata;
    try {
      metadata = await adminStorageLayer.uploadObject(upload);
    } catch (err) {
      if (err instanceof ForbiddenError) {
        return res.sendStatus(403);
      }
      throw err;
    }
    return res.json(new CloudStorageObjectMetadata(metadata));
  });

  gcloudStorageAPI.post("/b/:bucketId/o/:objectId/acl", async (req, res) => {
    // TODO(abehaskins) Link to a doc with more info
    EmulatorLogger.forEmulator(Emulators.STORAGE).log(
      "WARN_ONCE",
      "Cloud Storage ACLs are not supported in the Storage Emulator. All related methods will succeed, but have no effect.",
    );
    let getObjectResponse: GetObjectResponse;
    try {
      getObjectResponse = await adminStorageLayer.getObject({
        bucketId: req.params.bucketId,
        decodedObjectId: req.params.objectId,
      });
    } catch (err) {
      if (err instanceof NotFoundError) {
        return sendObjectNotFound(req, res);
      }
      if (err instanceof ForbiddenError) {
        return res.sendStatus(403);
      }
      throw err;
    }
    const { metadata } = getObjectResponse;
    // We do an empty update to step metageneration forward;
    metadata.update({});
    const selfLink = EmulatorRegistry.url(Emulators.STORAGE);
    selfLink.pathname = `/storage/v1/b/${metadata.bucket}/o/${encodeURIComponent(
      metadata.name,
    )}/acl/allUsers`;
    return res.json({
      kind: "storage#objectAccessControl",
      object: metadata.name,
      id: `${req.params.bucketId}/${metadata.name}/${metadata.generation}/allUsers`,
      selfLink: selfLink.toString(),
      bucket: metadata.bucket,
      entity: req.body.entity,
      role: req.body.role,
      etag: "someEtag",
      generation: metadata.generation.toString(),
    } as CloudStorageObjectAccessControlMetadata);
  });

  gcloudStorageAPI.post("/upload/storage/v1/b/:bucketId/o", async (req, res) => {
    const uploadType = req.query.uploadType || req.header("X-Goog-Upload-Protocol");

    // Resumable upload protocol.
    if (uploadType === "resumable") {
      const name = getIncomingFileNameFromRequest(req.query, req.body);
      if (name === undefined) {
        res.sendStatus(400);
        return;
      }
      const contentType = req.header("x-upload-content-type");
      const upload = uploadService.startResumableUpload({
        bucketId: req.params.bucketId,
        objectId: name,
        metadata: { contentType, ...req.body },
        authorization: req.header("authorization"),
      });

      const uploadUrl = EmulatorRegistry.url(Emulators.STORAGE, req);
      uploadUrl.pathname = `/upload/storage/v1/b/${req.params.bucketId}/o`;
      uploadUrl.searchParams.set("name", name);
      uploadUrl.searchParams.set("uploadType", "resumable");
      uploadUrl.searchParams.set("upload_id", upload.id);
      return res.header("location", uploadUrl.toString()).sendStatus(200);
    }

    async function finalizeOneShotUpload(upload: Upload) {
      let metadata: StoredFileMetadata;
      try {
        metadata = await adminStorageLayer.uploadObject(upload);
      } catch (err) {
        if (err instanceof ForbiddenError) {
          return res.sendStatus(403);
        }
        throw err;
      }
      return res.status(200).json(new CloudStorageObjectMetadata(metadata));
    }

    // Multipart upload protocol.
    if (uploadType === "multipart") {
      const contentTypeHeader = req.header("content-type") || req.header("x-upload-content-type");
      const contentType = req.header("x-upload-content-type");
      if (!contentTypeHeader) {
        return res.sendStatus(400);
      }
      let metadataRaw: string;
      let dataRaw: Buffer;
      try {
        ({ metadataRaw, dataRaw } = parseObjectUploadMultipartRequest(
          contentTypeHeader,
          await reqBodyToBuffer(req),
        ));
      } catch (err) {
        if (err instanceof Error) {
          return res.status(400).json({
            error: {
              code: 400,
              message: err.message,
            },
          });
        }
        throw err;
      }

      const name = getIncomingFileNameFromRequest(req.query, JSON.parse(metadataRaw));
      if (name === undefined) {
        res.sendStatus(400);
        return;
      }
      const upload = uploadService.multipartUpload({
        bucketId: req.params.bucketId,
        objectId: name,
        metadata: { contentType, ...JSON.parse(metadataRaw) },
        dataRaw: dataRaw,
        authorization: req.header("authorization"),
      });
      return await finalizeOneShotUpload(upload);
    }

    // Default to media (data-only) upload protocol.
    const name = req.query.name;
    if (!name) {
      res.sendStatus(400);
    }

    const upload = uploadService.mediaUpload({
      bucketId: req.params.bucketId,
      objectId: name!.toString(),
      dataRaw: await reqBodyToBuffer(req),
      authorization: req.header("authorization"),
    });
    return await finalizeOneShotUpload(upload);
  });

  gcloudStorageAPI.get("/:bucketId/:objectId(**)", async (req, res) => {
    const decodedObjectId = decodeURIComponent(req.params.objectId);

    // Check for signed URL authorization
    const signedAuth = validateSignedUrlAuth(req, req.params.bucketId, decodedObjectId, "GET");
    if (signedAuth.authorized === false) {
      return res.status(403).json({
        error: { code: 403, message: signedAuth.error },
      });
    }

    let getObjectResponse: GetObjectResponse;
    try {
      getObjectResponse = await adminStorageLayer.getObject({
        bucketId: req.params.bucketId,
        decodedObjectId: decodedObjectId,
      });
    } catch (err) {
      if (err instanceof NotFoundError) {
        return sendObjectNotFound(req, res);
      }
      if (err instanceof ForbiddenError) {
        return res.sendStatus(403);
      }
      throw err;
    }
    return sendFileBytes(getObjectResponse.metadata, getObjectResponse.data, req, res);
  });

  gcloudStorageAPI.post(
    "/b/:bucketId/o/:objectId/:method(rewriteTo|copyTo)/b/:destBucketId/o/:destObjectId",
    (req, res, next) => {
      if (req.params.method === "rewriteTo" && req.query.rewriteToken) {
        // Don't yet support multi-request copying
        return next();
      }
      let metadata: StoredFileMetadata;
      try {
        metadata = adminStorageLayer.copyObject({
          sourceBucket: req.params.bucketId,
          sourceObject: req.params.objectId,
          destinationBucket: req.params.destBucketId,
          destinationObject: req.params.destObjectId,
          incomingMetadata: req.body,
          // TODO(tonyjhuang): Until we have a way of validating OAuth tokens passed by
          // the GCS sdk or gcloud tool, we must assume all requests have valid admin creds.
          // authorization: req.header("authorization")
          authorization: "Bearer owner",
        });
      } catch (err) {
        if (err instanceof NotFoundError) {
          return sendObjectNotFound(req, res);
        }
        if (err instanceof ForbiddenError) {
          return res.sendStatus(403);
        }
        throw err;
      }

      const resource = new CloudStorageObjectMetadata(metadata);

      res.status(200);
      if (req.params.method === "copyTo") {
        // See https://cloud.google.com/storage/docs/json_api/v1/objects/copy#response
        return res.json(resource);
      } else if (req.params.method === "rewriteTo") {
        // See https://cloud.google.com/storage/docs/json_api/v1/objects/rewrite#response
        return res.json({
          kind: "storage#rewriteResponse",
          totalBytesRewritten: String(metadata.size),
          objectSize: String(metadata.size),
          done: true,
          resource,
        });
      } else {
        return next();
      }
    },
  );

  /**
   * POST /storage/v1/b/:bucketId/o/:objectId/signedUrl
   *
   * Custom emulator endpoint for generating signed URLs.
   * This is not part of the real GCS API - it's an emulator convenience
   * that allows local development with applications using signed URLs.
   *
   * Request body:
   * {
   *   "method": "GET" | "PUT" | "DELETE",
   *   "expiresIn": number (seconds, 1 to 604800),
   *   "contentType": string (optional, for PUT)
   * }
   *
   * Response:
   * {
   *   "signedUrl": string,
   *   "expiresAt": number (unix timestamp ms)
   * }
   */
  gcloudStorageAPI.post(
    "/storage/v1/b/:bucketId/o/:objectId/signedUrl",
    async (req: Request, res: Response) => {
      const { bucketId, objectId } = req.params;
      const { method, expiresIn, contentType } = req.body as {
        method?: string;
        expiresIn?: number | string;
        contentType?: string;
      };

      // Validate method
      const normalizedMethod = (method || "GET").toUpperCase();
      if (!["GET", "PUT", "DELETE"].includes(normalizedMethod)) {
        return res.status(400).json({
          error: {
            code: 400,
            message: `Invalid method: ${method}. Must be GET, PUT, or DELETE`,
          },
        });
      }

      // Validate expiration
      const expiresInSeconds =
        typeof expiresIn === "string" ? parseInt(expiresIn, 10) : expiresIn ?? 3600;
      if (isNaN(expiresInSeconds) || expiresInSeconds < MIN_EXPIRES_IN_SECONDS) {
        return res.status(400).json({
          error: {
            code: 400,
            message: `expiresIn must be at least ${MIN_EXPIRES_IN_SECONDS} second`,
          },
        });
      }
      if (expiresInSeconds > MAX_EXPIRES_IN_SECONDS) {
        return res.status(400).json({
          error: {
            code: 400,
            message: `expiresIn cannot exceed ${MAX_EXPIRES_IN_SECONDS} (7 days)`,
          },
        });
      }

      // Decode object ID (comes URL-encoded from path)
      const decodedObjectId = decodeURIComponent(objectId);

      // Generate token
      const token = signedUrlManager.generateToken(
        bucketId,
        decodedObjectId,
        normalizedMethod as SignedUrlMethod,
        expiresInSeconds,
        contentType,
      );

      // Build URL using request host
      const emulatorUrl = EmulatorRegistry.url(Emulators.STORAGE, req);
      const signedUrl = signedUrlManager.buildSignedUrl(
        emulatorUrl.origin,
        bucketId,
        decodedObjectId,
        token,
      );

      return res.json({
        signedUrl,
        expiresAt: token.expiresAt,
      });
    },
  );

  gcloudStorageAPI.all("/**", (req, res) => {
    if (process.env.STORAGE_EMULATOR_DEBUG) {
      console.table(req.headers);
      console.log(req.method, req.url);
      res.status(501).json("endpoint not implemented");
    } else {
      res.sendStatus(501);
    }
  });

  return gcloudStorageAPI;
}

/** Sends 404 matching API */
function sendObjectNotFound(req: Request, res: Response): void {
  res.status(404);
  const message = `No such object: ${req.params.bucketId}/${req.params.objectId}`;
  if (req.method === "GET" && req.query.alt === "media") {
    res.send(message);
  } else {
    res.json({
      error: {
        code: 404,
        message,
        errors: [
          {
            message,
            domain: "global",
            reason: "notFound",
          },
        ],
      },
    });
  }
}

function getIncomingFileNameFromRequest(
  query: Query,
  metadata: IncomingMetadata,
): string | undefined {
  const name = query?.name?.toString() || metadata?.name;
  return name?.startsWith("/") ? name.slice(1) : name;
}
