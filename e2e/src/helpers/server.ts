import { spawn, ChildProcess } from "node:child_process";
import { mkdtemp, cp, mkdir, writeFile, rm, chmod } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";

const PROJECT_ROOT = resolve(import.meta.dirname, "..", "..", "..");
const BACKEND_DIR = join(PROJECT_ROOT, "backend");
const TESTDATA_DIR = join(BACKEND_DIR, "testdata");
const FRONTEND_DIST = join(PROJECT_ROOT, "frontend", "dist");
const BINARY_NAME = process.platform === "win32" ? "pwsafe-service.exe" : "pwsafe-service";

export interface RateLimitTierOptions {
  rate: number;
  burst: number;
}

export interface ServerOptions {
  syncInterval?: string; // e.g., "3s", "15m"
  defaultTheme?: "light" | "dark";
  maxSafeFileSize?: number;
  authMode?: "disabled" | "enabled";
  password?: string;
  sessionTimeout?: string; // e.g., "2s", "3m"
  bcryptCost?: number;
  maxSessions?: number;
  maxSessionLifetime?: string;
  mockProvider?: Record<string, unknown>;
  settingsContent?: string | null;
  omitStaticIndex?: boolean;
  staticDirectoryCreationFailure?: boolean;
  omitEnvironment?: boolean;
  workingDirectory?: string;
  skipAuthSetup?: boolean; // skip auto-setup (for auth-setup tests)
  trustedProxies?: string[]; // IPs allowed to set proxy headers
  relativePaths?: boolean; // pass config, data, and static directories relative to backend/
  rateLimiter?: {
    standard?: RateLimitTierOptions;
    strict?: RateLimitTierOptions;
    web?: RateLimitTierOptions;
  };
}

export class ServerInstance {
  private process: ChildProcess | null = null;
  private stderr: string = "";
  private tempDir: string = "";
  private options: ServerOptions;

  public baseUrl: string = "";
  public csrfToken: string = "";
  public configDir: string = "";
  public dataDir: string = "";

  constructor(options: ServerOptions = {}) {
    this.options = options;
  }

  getLogs(): string {
    return this.stderr;
  }

  async start(): Promise<void> {
    this.tempDir = await mkdtemp(join(tmpdir(), "pwsafe-e2e-"));

    const configDir = join(this.tempDir, "config");
    this.configDir = configDir;
    const dataDir = join(this.tempDir, "data");
    this.dataDir = dataDir;
    const staticDir = join(this.tempDir, "static");
    const staticDataDir = join(dataDir, "static");

    await mkdir(configDir, { recursive: true });
    await mkdir(staticDataDir, { recursive: true });

    // Copy test fixtures into data/static/
    await cp(TESTDATA_DIR, staticDataDir, { recursive: true });
    if (this.options.staticDirectoryCreationFailure) {
      await rm(staticDataDir, { recursive: true });
      await chmod(dataDir, 0o500);
    }

    // Copy built frontend
    await cp(FRONTEND_DIST, staticDir, { recursive: true });
    if (this.options.omitStaticIndex) {
      await rm(join(staticDir, "index.html"));
    }

    const binaryPath = join(BACKEND_DIR, BINARY_NAME);
    const envConfigDir = this.options.relativePaths ? relative(BACKEND_DIR, configDir) : configDir;
    const envDataDir = this.options.relativePaths ? relative(BACKEND_DIR, dataDir) : dataDir;
    const envStaticDir = this.options.relativePaths ? relative(BACKEND_DIR, staticDir) : staticDir;

    // Find a free port before starting so we can set baseUrl in settings
    const port = await this.findFreePort();
    this.baseUrl = `http://127.0.0.1:${port}`;

    // Write settings.json with mock provider enabled and correct base URL
    const settings: Record<string, unknown> = {
      baseUrl: this.baseUrl,
      providers: {
        mock: this.options.mockProvider ?? {},
      },
    };
    if (this.options.syncInterval) {
      settings.syncInterval = this.options.syncInterval;
    }
    if (this.options.defaultTheme) {
      settings.defaultTheme = this.options.defaultTheme;
    }
    if (this.options.maxSafeFileSize) {
      settings.maxSafeFileSize = this.options.maxSafeFileSize;
    }
    const auth: Record<string, string | number> = {};
    if (this.options.sessionTimeout) {
      auth.sessionTimeout = this.options.sessionTimeout;
    }
    if (this.options.bcryptCost) {
      auth.bcryptCost = this.options.bcryptCost;
    }
    if (this.options.maxSessions) {
      auth.maxSessions = this.options.maxSessions;
    }
    if (this.options.maxSessionLifetime) {
      auth.maxSessionLifetime = this.options.maxSessionLifetime;
    }
    if (this.options.skipAuthSetup && this.options.authMode) {
      auth.mode = this.options.authMode;
    }
    if (Object.keys(auth).length > 0) {
      settings.auth = auth;
    }
    if (this.options.rateLimiter) {
      settings.rateLimiter = this.options.rateLimiter;
    }
    if (this.options.trustedProxies) {
      settings.trustedProxies = this.options.trustedProxies;
    }
    if (this.options.settingsContent !== null) {
      await writeFile(join(configDir, "settings.json"), this.options.settingsContent ?? JSON.stringify(settings, null, 2));
    }

    this.stderr = "";
    const serverEnv = this.options.omitEnvironment
      ? { ...process.env }
      : {
          ...process.env,
          PWSAFE_CONFIG_DIR: envConfigDir,
          PWSAFE_DATA_DIR: envDataDir,
          PWSAFE_STATIC_DIR: envStaticDir,
          PWSAFE_PORT: String(port),
        };
    if (this.options.omitEnvironment) {
      delete serverEnv.PWSAFE_CONFIG_DIR;
      delete serverEnv.PWSAFE_DATA_DIR;
      delete serverEnv.PWSAFE_STATIC_DIR;
      delete serverEnv.PWSAFE_PORT;
    }

    this.process = spawn(binaryPath, [], {
      cwd: this.options.workingDirectory ?? BACKEND_DIR,
      env: serverEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    this.process.stderr?.on("data", (chunk) => {
      this.stderr += chunk.toString();
    });

    // Wait for server to be ready
    await this.waitForReady();

    // Extract CSRF token from served HTML
    await this.extractCsrfToken();

    // Setup auth mode (default to "disabled" so existing tests keep working)
    if (!this.options.skipAuthSetup) {
      const mode = this.options.authMode ?? "disabled";
      const setupBody: Record<string, string> = { mode };
      if (mode === "enabled" && this.options.password) {
        setupBody.password = this.options.password;
      }
      const setupResp = await fetch(`${this.baseUrl}/api/auth/setup`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-PWSAFE-CSRF-Token": this.csrfToken },
        body: JSON.stringify(setupBody),
      });
      if (!setupResp.ok) throw new Error(`Auth setup failed: ${await setupResp.text()}`);
    }
  }

  async startExpectFailure(expected: string): Promise<void> {
    try {
      await this.start();
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      if (!message.includes(expected)) {
        throw new Error(`Expected startup failure containing ${JSON.stringify(expected)}, got: ${message}`);
      }
      await this.stop();
      return;
    }

    await this.stop();
    throw new Error(`Expected startup failure containing ${JSON.stringify(expected)}, but the server started`);
  }

  async stop(): Promise<void> {
    if (this.process) {
      if (this.process.exitCode === null) {
        // Send SIGTERM for graceful shutdown (flushes coverage data)
        this.process.kill("SIGTERM");
        // Wait briefly for process to exit
        await new Promise<void>((resolve) => {
          const timeout = setTimeout(() => {
            this.process?.kill("SIGKILL");
            resolve();
          }, 3000);
          this.process!.on("exit", () => {
            clearTimeout(timeout);
            resolve();
          });
        });
      }
      this.process = null;
    }
    if (this.tempDir) {
      try {
        if (this.options.staticDirectoryCreationFailure) {
          await chmod(this.dataDir, 0o700);
        }
        await rm(this.tempDir, { recursive: true, force: true });
      } catch {
        // Best effort cleanup
      }
    }
  }

  private async findFreePort(): Promise<number> {
    const { createServer } = await import("node:net");
    return new Promise((resolve, reject) => {
      const server = createServer();
      server.listen(0, () => {
        const addr = server.address();
        if (addr && typeof addr === "object") {
          const port = addr.port;
          server.close(() => resolve(port));
        } else {
          reject(new Error("Failed to get port"));
        }
      });
    });
  }

  private async waitForReady(timeoutMs = 10000): Promise<void> {
    const start = Date.now();
    const interval = 100;

    while (Date.now() - start < timeoutMs) {
      if (this.process?.exitCode !== null) {
        throw new Error(this.stderr.trim() || `Server exited with code ${this.process?.exitCode}`);
      }
      try {
        const resp = await fetch(`${this.baseUrl}/api/health`, {
          signal: AbortSignal.timeout(250),
        });
        if (resp.ok) return;
      } catch {
        // Server not ready yet
      }
      await new Promise((r) => setTimeout(r, interval));
    }
    throw new Error(`Server failed to become ready within ${timeoutMs}ms at ${this.baseUrl}`);
  }

  private async extractCsrfToken(): Promise<void> {
    const resp = await fetch(`${this.baseUrl}/web/`);
    const html = await resp.text();
    const match = html.match(/window\.__PWSAFE_CSRF_TOKEN="([a-f0-9]+)"/);
    if (!match) {
      throw new Error("Failed to extract CSRF token from served HTML");
    }
    this.csrfToken = match[1];
  }
}
