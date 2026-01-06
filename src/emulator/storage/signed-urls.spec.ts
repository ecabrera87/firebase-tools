import { expect } from "chai";

import {
  SignedUrlManager,
  SignedUrlMethod,
  MAX_EXPIRES_IN_SECONDS,
  MIN_EXPIRES_IN_SECONDS,
} from "./signed-urls";

describe("SignedUrlManager", () => {
  let manager: SignedUrlManager;

  beforeEach(() => {
    manager = new SignedUrlManager();
  });

  afterEach(() => {
    manager.destroy();
  });

  describe("#generateToken()", () => {
    it("should generate a valid token with UUID format", () => {
      const token = manager.generateToken("test-bucket", "path/to/file.txt", "GET", 3600);

      expect(token.token).to.be.a("string");
      // UUID v4 format: xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx
      expect(token.token).to.match(
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i,
      );
    });

    it("should store correct metadata in token", () => {
      const token = manager.generateToken(
        "my-bucket",
        "uploads/image.jpg",
        "PUT",
        7200,
        "image/jpeg",
      );

      expect(token.bucketId).to.equal("my-bucket");
      expect(token.objectId).to.equal("uploads/image.jpg");
      expect(token.method).to.equal("PUT");
      expect(token.contentType).to.equal("image/jpeg");
    });

    it("should set expiration time correctly", () => {
      const before = Date.now();
      const token = manager.generateToken("bucket", "file.txt", "GET", 3600);
      const after = Date.now();

      // Token should expire approximately 3600 seconds from now
      expect(token.expiresAt).to.be.at.least(before + 3600 * 1000);
      expect(token.expiresAt).to.be.at.most(after + 3600 * 1000);
    });

    it("should store token for later validation", () => {
      const token = manager.generateToken("bucket", "file.txt", "GET", 3600);

      expect(manager.size).to.equal(1);
      const result = manager.validateToken(token.token, "bucket", "file.txt", "GET");
      expect(result.valid).to.be.true;
    });

    it("should handle all supported methods", () => {
      const methods: SignedUrlMethod[] = ["GET", "PUT", "DELETE"];

      methods.forEach((method) => {
        const token = manager.generateToken("bucket", `file-${method}.txt`, method, 3600);
        expect(token.method).to.equal(method);
      });
    });
  });

  describe("#validateToken()", () => {
    it("should validate a correct token", () => {
      const token = manager.generateToken("bucket", "file.txt", "GET", 3600);

      const result = manager.validateToken(token.token, "bucket", "file.txt", "GET");

      expect(result.valid).to.be.true;
      expect(result.token).to.deep.equal(token);
      expect(result.error).to.be.undefined;
    });

    it("should reject unknown tokens", () => {
      const result = manager.validateToken("unknown-token-id", "bucket", "file.txt", "GET");

      expect(result.valid).to.be.false;
      expect(result.error).to.include("unknown");
    });

    it("should reject expired tokens", async () => {
      const token = manager.generateToken("bucket", "file.txt", "GET", 1);
      await new Promise((resolve) => setTimeout(resolve, 1100));

      const result = manager.validateToken(token.token, "bucket", "file.txt", "GET");

      expect(result.valid).to.be.false;
      expect(result.error).to.include("expired");
    }).timeout(3000);

    it("should reject bucket mismatch", () => {
      const token = manager.generateToken("bucket-a", "file.txt", "GET", 3600);

      const result = manager.validateToken(token.token, "bucket-b", "file.txt", "GET");

      expect(result.valid).to.be.false;
      expect(result.error).to.include("bucket");
    });

    it("should reject object mismatch", () => {
      const token = manager.generateToken("bucket", "file-a.txt", "GET", 3600);

      const result = manager.validateToken(token.token, "bucket", "file-b.txt", "GET");

      expect(result.valid).to.be.false;
      expect(result.error).to.include("object");
    });

    it("should reject method mismatch", () => {
      const token = manager.generateToken("bucket", "file.txt", "GET", 3600);

      const result = manager.validateToken(token.token, "bucket", "file.txt", "PUT");

      expect(result.valid).to.be.false;
      expect(result.error).to.include("PUT");
    });

    it("should be case-insensitive for method validation", () => {
      const token = manager.generateToken("bucket", "file.txt", "GET", 3600);

      const result = manager.validateToken(token.token, "bucket", "file.txt", "get");

      expect(result.valid).to.be.true;
    });

    it("should return the stored token on successful validation", () => {
      const token = manager.generateToken("bucket", "file.txt", "PUT", 3600, "text/plain");

      const result = manager.validateToken(token.token, "bucket", "file.txt", "PUT");

      expect(result.valid).to.be.true;
      expect(result.token?.contentType).to.equal("text/plain");
    });
  });

  describe("#buildSignedUrl()", () => {
    it("should build URL with required GCS V4 parameters", () => {
      const token = manager.generateToken("my-bucket", "uploads/image.jpg", "PUT", 3600);
      const url = manager.buildSignedUrl(
        "http://localhost:9199",
        "my-bucket",
        "uploads/image.jpg",
        token,
      );

      expect(url).to.include("http://localhost:9199");
      expect(url).to.include("my-bucket");
      expect(url).to.include(encodeURIComponent("uploads/image.jpg"));
      expect(url).to.include("X-Goog-Algorithm=GOOG4-RSA-SHA256");
      expect(url).to.include("X-Goog-Credential=");
      expect(url).to.include("X-Goog-Date=");
      expect(url).to.include("X-Goog-Expires=");
      expect(url).to.include("X-Goog-SignedHeaders=host");
      expect(url).to.include(`X-Goog-Signature=emulator_${token.token}`);
    });

    it("should encode object path correctly", () => {
      const token = manager.generateToken("bucket", "path/with spaces/file.txt", "GET", 3600);
      const url = manager.buildSignedUrl(
        "http://localhost:9199",
        "bucket",
        "path/with spaces/file.txt",
        token,
      );

      expect(url).to.include(encodeURIComponent("path/with spaces/file.txt"));
    });

    it("should use correct URL path format", () => {
      const token = manager.generateToken("bucket", "file.txt", "GET", 3600);
      const url = manager.buildSignedUrl("http://localhost:9199", "bucket", "file.txt", token);

      expect(url).to.include("/storage/v1/b/bucket/o/file.txt");
    });
  });

  describe("#extractToken()", () => {
    it("should extract token from emulator signature", () => {
      const tokenId = "550e8400-e29b-41d4-a716-446655440000";
      const signature = `emulator_${tokenId}`;

      const result = manager.extractToken(signature);

      expect(result).to.equal(tokenId);
    });

    it("should return null for non-emulator signatures", () => {
      expect(manager.extractToken("real-signature-here")).to.be.null;
      expect(manager.extractToken("GOOG4-signature-value")).to.be.null;
    });

    it("should return null for undefined input", () => {
      expect(manager.extractToken(undefined)).to.be.null;
    });

    it("should return null for empty string", () => {
      expect(manager.extractToken("")).to.be.null;
    });
  });

  describe("#isSignedUrlRequest()", () => {
    it("should return true when X-Goog-Signature is present", () => {
      const query = { "X-Goog-Signature": "emulator_abc123" };

      expect(manager.isSignedUrlRequest(query)).to.be.true;
    });

    it("should return true when X-Goog-Algorithm is present", () => {
      const query = { "X-Goog-Algorithm": "GOOG4-RSA-SHA256" };

      expect(manager.isSignedUrlRequest(query)).to.be.true;
    });

    it("should return false for regular requests", () => {
      const query = { alt: "media", token: "download-token" };

      expect(manager.isSignedUrlRequest(query)).to.be.false;
    });

    it("should return false for empty query", () => {
      expect(manager.isSignedUrlRequest({})).to.be.false;
    });
  });

  describe("#cleanup()", () => {
    it("should remove expired tokens", async () => {
      manager.generateToken("bucket", "file1.txt", "GET", 1);
      manager.generateToken("bucket", "file2.txt", "GET", 3600);

      expect(manager.size).to.equal(2);

      await new Promise((resolve) => setTimeout(resolve, 1100));
      manager.cleanup();

      expect(manager.size).to.equal(1);
    }).timeout(3000);

    it("should not remove unexpired tokens", () => {
      manager.generateToken("bucket", "file1.txt", "GET", 3600);
      manager.generateToken("bucket", "file2.txt", "PUT", 7200);

      manager.cleanup();

      expect(manager.size).to.equal(2);
    });
  });

  describe("#clear()", () => {
    it("should remove all tokens", () => {
      manager.generateToken("bucket", "file1.txt", "GET", 3600);
      manager.generateToken("bucket", "file2.txt", "PUT", 3600);
      manager.generateToken("bucket", "file3.txt", "DELETE", 3600);

      expect(manager.size).to.equal(3);

      manager.clear();

      expect(manager.size).to.equal(0);
    });
  });

  describe("constants", () => {
    it("should have correct maximum expiration", () => {
      expect(MAX_EXPIRES_IN_SECONDS).to.equal(604800); // 7 days
    });

    it("should have correct minimum expiration", () => {
      expect(MIN_EXPIRES_IN_SECONDS).to.equal(1);
    });
  });
});
