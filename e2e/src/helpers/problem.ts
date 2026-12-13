import { expect } from "vitest";
import type { ProblemDetails } from "../../../frontend/src/api/client";

export const problems = {
  authenticationRequired: {
    type: "urn:pwsafe-service:problem:authentication-required",
    title: "Authentication required",
    status: 401,
    detail: "A valid service session is required.",
  },
  invalidCredentials: {
    type: "urn:pwsafe-service:problem:invalid-credentials",
    title: "Invalid credentials",
    status: 401,
    detail: "The supplied service password is invalid.",
  },
  requestVerificationFailed: {
    type: "urn:pwsafe-service:problem:request-verification-failed",
    title: "Request verification failed",
    status: 403,
    detail: "The CSRF token is missing or invalid.",
  },
  safeUnlockFailed: {
    type: "urn:pwsafe-service:problem:safe-unlock-failed",
    title: "Safe could not be unlocked",
    status: 422,
    detail: "Invalid password or corrupted file.",
  },
  safeNotFound: {
    type: "urn:pwsafe-service:problem:safe-not-found",
    title: "Safe not found",
    status: 404,
    detail: "The requested safe does not exist.",
  },
  entryNotFound: {
    type: "urn:pwsafe-service:problem:entry-not-found",
    title: "Entry not found",
    status: 404,
    detail: "The requested safe entry does not exist.",
  },
  payloadTooLarge: {
    type: "urn:pwsafe-service:problem:payload-too-large",
    title: "Request body too large",
    status: 413,
    detail: "The request body exceeds the allowed size.",
  },
  rateLimitExceeded: {
    type: "urn:pwsafe-service:problem:rate-limit-exceeded",
    title: "Rate limit exceeded",
    status: 429,
    detail: "Too many requests were sent. Try again later.",
  },
} satisfies Record<string, ProblemDetails>;

export async function expectProblem(response: Response, expected: ProblemDetails) {
  expect(response.status).toBe(expected.status);
  expect(response.headers.get("content-type")).toContain("application/problem+json");
  expect(await response.json()).toEqual(expected);
}

export function expectProblemResult(
  result: { status: number; contentType: string | null; body: unknown },
  expected: ProblemDetails,
) {
  expect(result.status).toBe(expected.status);
  expect(result.contentType).toContain("application/problem+json");
  expect(result.body).toEqual(expected);
}
