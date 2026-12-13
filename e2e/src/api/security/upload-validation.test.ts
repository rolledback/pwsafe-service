import { it, expect } from "vitest";
import { describeDualMode } from "../../helpers/dual-mode";
import { expectProblem } from "../../helpers/problem";

const invalidExtensionProblem = {
  type: "about:blank",
  title: "Bad Request",
  status: 400,
  detail: "Only .psafe3 files are allowed",
};

describeDualMode("Upload Validation", { rateLimiter: { standard: { rate: 100, burst: 100 } } }, (getApi) => {
  it("rejects malformed multipart uploads", async () => {
    const response = await getApi().raw("POST", "/api/providers/static/files", {
      headers: { "Content-Type": "multipart/form-data; boundary=broken" },
      body: "--broken",
    });
    await expectProblem(response, {
      type: "about:blank",
      title: "Bad Request",
      status: 400,
      detail: "Failed to parse upload",
    });
  });

  it("rejects multipart uploads without a file", async () => {
    const response = await getApi().raw("POST", "/api/providers/static/files", {
      body: new FormData(),
    });
    await expectProblem(response, {
      type: "about:blank",
      title: "Bad Request",
      status: 400,
      detail: "No file provided",
    });
  });

  it("rejects filenames that sanitize to empty", async () => {
    const boundary = "pwsafe-boundary";
    const body = [
      `--${boundary}`,
      'Content-Disposition: form-data; name="file"; filename="???"',
      "Content-Type: application/octet-stream",
      "",
      "fake safe",
      `--${boundary}--`,
      "",
    ].join("\r\n");
    const response = await getApi().raw("POST", "/api/providers/static/files", {
      headers: { "Content-Type": `multipart/form-data; boundary=${boundary}` },
      body,
    });
    await expectProblem(response, {
      type: "about:blank",
      title: "Bad Request",
      status: 400,
      detail: "Invalid filename",
    });
  });

  it("rejects special path filenames", async () => {
    const boundary = "pwsafe-boundary";
    const body = [
      `--${boundary}`,
      'Content-Disposition: form-data; name="file"; filename="."',
      "Content-Type: application/octet-stream",
      "",
      "fake safe",
      `--${boundary}--`,
      "",
    ].join("\r\n");
    const response = await getApi().raw("POST", "/api/providers/static/files", {
      headers: { "Content-Type": `multipart/form-data; boundary=${boundary}` },
      body,
    });
    await expectProblem(response, {
      type: "about:blank",
      title: "Bad Request",
      status: 400,
      detail: "Invalid filename",
    });
  });

  it("sanitizes path components from uploaded filenames", async () => {
    const boundary = "pwsafe-boundary";
    const body = [
      `--${boundary}`,
      'Content-Disposition: form-data; name="file"; filename="../../nested.psafe3"',
      "Content-Type: application/octet-stream",
      "",
      "fake safe",
      `--${boundary}--`,
      "",
    ].join("\r\n");
    const response = await getApi().raw("POST", "/api/providers/static/files", {
      headers: { "Content-Type": `multipart/form-data; boundary=${boundary}` },
      body,
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ success: true, name: "nested.psafe3" });
  });

  it("rejects filenames whose extension is removed by length limiting", async () => {
    const filename = `${"a".repeat(256)}.psafe3`;
    const response = await getApi().uploadStaticSafe(filename, Buffer.from("safe"));
    await expectProblem(response, invalidExtensionProblem);
  });

  it("rejects upload with .txt extension", async () => {
    const api = getApi();
    const content = Buffer.from("fake content");
    const resp = await api.uploadStaticSafe("test.txt", content);
    await expectProblem(resp, invalidExtensionProblem);
  });

  it("accepts upload with .psafe3 extension", async () => {
    const api = getApi();
    const content = Buffer.from("fake psafe3 content");
    const resp = await api.uploadStaticSafe("test-upload.psafe3", content);
    // Should succeed (200) or conflict (409 if already exists)
    expect([200, 409]).toContain(resp.status);
  });

  it("rejects upload with no extension", async () => {
    const api = getApi();
    const content = Buffer.from("fake content");
    const resp = await api.uploadStaticSafe("noextension", content);
    await expectProblem(resp, invalidExtensionProblem);
  });

  it("rejects upload with .psafe3.txt double extension", async () => {
    const api = getApi();
    const content = Buffer.from("fake content");
    const resp = await api.uploadStaticSafe("test.psafe3.txt", content);
    await expectProblem(resp, invalidExtensionProblem);
  });

  it("rejects oversized file upload", async () => {
    const api = getApi();
    // Create a buffer slightly over 10MB (default maxSafeFileSize)
    const oversizedContent = Buffer.alloc(11 * 1024 * 1024, 0x41);
    const resp = await api.uploadStaticSafe("oversized.psafe3", oversizedContent);
    await expectProblem(resp, {
      type: "about:blank",
      title: "Request Entity Too Large",
      status: 413,
      detail: "Request body too large",
    });
  });

  describeDualMode("Post-parse upload size validation", { maxSafeFileSize: 100 }, (getApi) => {
    it("removes a file that exceeds the configured limit after multipart parsing", async () => {
      const response = await getApi().uploadStaticSafe("too-large.psafe3", Buffer.alloc(101, 0x41));
      await expectProblem(response, {
        type: "about:blank",
        title: "Request Entity Too Large",
        status: 413,
        detail: "File exceeds maximum size (100 bytes)",
      });
    });
  });
});
