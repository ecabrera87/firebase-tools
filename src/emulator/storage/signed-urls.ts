import * as uuid from "uuid";

import { EmulatorLogger } from "../emulatorLogger";
import { Emulators } from "../types";

/**
 * HTTP methods supported for signed URL operations.
 */
export type SignedUrlMethod = "GET" | "PUT" | "DELETE";

/**
 * Represents a signed URL token stored in memory.
 */
export interface SignedUrlToken {
  /** Unique identifier for this token */
  token: string;
  /** The bucket this token grants access to */
  bucketId: string;
  /** The object path this token grants access to */
  objectId: string;
  /** The HTTP method this token is valid for */
  method: SignedUrlMethod;
  /** Optional content type requirement for PUT requests */
  contentType?: string;
  /** Unix timestamp in milliseconds when this token expires */
  expiresAt: number;
}

/**
 * Result of token validation.
 */
export interface TokenValidationResult {
  valid: boolean;
  error?: string;
  token?: SignedUrlToken;
}

/** Maximum expiration time in seconds (7 days) */
export const MAX_EXPIRES_IN_SECONDS = 604800;

/** Minimum expiration time in seconds */
export const MIN_EXPIRES_IN_SECONDS = 1;

/** Cleanup interval in milliseconds (5 minutes) */
const CLEANUP_INTERVAL_MS = 5 * 60 * 1000;

/**
 * Manages signed URL tokens for the storage emulator.
 *
 * Instead of cryptographic signing (which requires service account keys),
 * we use UUID tokens that are validated against stored metadata.
 * This matches the approach used by fake-gcs-server and other emulators.
 */
export class SignedUrlManager {
  private tokens: Map<string, SignedUrlToken> = new Map();
  private cleanupInterval: ReturnType<typeof setInterval> | null = null;
  private logger = EmulatorLogger.forEmulator(Emulators.STORAGE);

  constructor() {
    // Cleanup expired tokens periodically
    this.cleanupInterval = setInterval(() => this.cleanup(), CLEANUP_INTERVAL_MS);
  }

  /**
   * Generates a signed URL token for an operation.
   * @param bucketId the bucket to grant access to
   * @param objectId the object path to grant access to
   * @param method the HTTP method to allow
   * @param expiresInSeconds how long until the token expires
   * @param contentType optional content type requirement for PUT requests
   * @return the generated token
   */
  generateToken(
    bucketId: string,
    objectId: string,
    method: SignedUrlMethod,
    expiresInSeconds: number,
    contentType?: string,
  ): SignedUrlToken {
    const token: SignedUrlToken = {
      token: uuid.v4(),
      bucketId,
      objectId,
      method,
      contentType,
      expiresAt: Date.now() + expiresInSeconds * 1000,
    };
    this.tokens.set(token.token, token);
    this.logger.log("DEBUG", `Generated signed URL token for ${method} ${bucketId}/${objectId}`);
    return token;
  }

  /**
   * Validates a token from an incoming request.
   * @param token the token string to validate
   * @param bucketId the bucket being accessed
   * @param objectId the object being accessed
   * @param method the HTTP method being used
   * @return validation result with error details if invalid
   */
  validateToken(
    token: string,
    bucketId: string,
    objectId: string,
    method: string,
  ): TokenValidationResult {
    const stored = this.tokens.get(token);

    if (!stored) {
      this.logger.log("DEBUG", `Signed URL token not found: ${token.substring(0, 8)}...`);
      return { valid: false, error: "Invalid or unknown token" };
    }

    if (stored.expiresAt < Date.now()) {
      this.tokens.delete(token);
      this.logger.log("DEBUG", `Signed URL token expired: ${token.substring(0, 8)}...`);
      return { valid: false, error: "Token expired" };
    }

    if (stored.bucketId !== bucketId) {
      return { valid: false, error: "Token bucket mismatch" };
    }

    if (stored.objectId !== objectId) {
      return { valid: false, error: "Token object mismatch" };
    }

    if (stored.method !== method.toUpperCase()) {
      return { valid: false, error: `Token not valid for ${method}` };
    }

    this.logger.log("DEBUG", `Signed URL token validated for ${method} ${bucketId}/${objectId}`);
    return { valid: true, token: stored };
  }

  /**
   * Builds a signed URL matching GCS V4 format.
   * @param host the host URL (e.g., "http://localhost:9199")
   * @param bucketId the bucket name
   * @param objectId the object path
   * @param token the generated token
   * @return the complete signed URL
   */
  buildSignedUrl(host: string, bucketId: string, objectId: string, token: SignedUrlToken): string {
    const encodedObject = encodeURIComponent(objectId);
    const now = new Date();
    const dateStr = now.toISOString().replace(/[-:]/g, "").split(".")[0] + "Z";
    const expiresSeconds = Math.max(1, Math.floor((token.expiresAt - Date.now()) / 1000));

    const params = new URLSearchParams({
      "X-Goog-Algorithm": "GOOG4-RSA-SHA256",
      "X-Goog-Credential": "firebase-storage-emulator@localhost/storage/goog4_request",
      "X-Goog-Date": dateStr,
      "X-Goog-Expires": String(expiresSeconds),
      "X-Goog-SignedHeaders": "host",
      "X-Goog-Signature": `emulator_${token.token}`,
    });

    // Use GCS-compatible path format
    return `${host}/storage/v1/b/${bucketId}/o/${encodedObject}?${params.toString()}`;
  }

  /**
   * Extracts token from X-Goog-Signature query parameter.
   * @param signature the signature query parameter value
   * @return the extracted token or null if not an emulator signature
   */
  extractToken(signature: string | undefined): string | null {
    if (!signature) {
      return null;
    }
    if (signature.startsWith("emulator_")) {
      return signature.substring(9);
    }
    return null;
  }

  /**
   * Checks if a request has signed URL parameters.
   * @param query the request query parameters
   * @return true if the request appears to be a signed URL request
   */
  isSignedUrlRequest(query: Record<string, unknown>): boolean {
    return !!(query["X-Goog-Signature"] || query["X-Goog-Algorithm"]);
  }

  /**
   * Cleans up expired tokens from memory.
   */
  cleanup(): void {
    const now = Date.now();
    let cleaned = 0;
    for (const [key, token] of this.tokens) {
      if (token.expiresAt < now) {
        this.tokens.delete(key);
        cleaned++;
      }
    }
    if (cleaned > 0) {
      this.logger.log("DEBUG", `Cleaned up ${cleaned} expired signed URL tokens`);
    }
  }

  /**
   * Stops the cleanup interval (for graceful shutdown).
   */
  destroy(): void {
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
      this.cleanupInterval = null;
    }
  }

  /**
   * Clears all tokens (for testing or reset).
   */
  clear(): void {
    this.tokens.clear();
  }

  /**
   * Gets the current token count (for debugging/testing).
   */
  get size(): number {
    return this.tokens.size;
  }
}

// Singleton instance for use across the emulator
export const signedUrlManager = new SignedUrlManager();
