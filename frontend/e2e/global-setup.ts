import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { accessSync, constants } from "node:fs";
import { resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import type { TestProject } from "vitest/node";

declare module "vitest" {
  export interface ProvidedContext {
    /** Origin of the live loopback API, such as http://127.0.0.1:41234. */
    apiOrigin: string;
    /** The only token that API accepts. Synthetic and new for every run. */
    apiToken: string;
  }
}

const frontend = fileURLToPath(new URL("..", import.meta.url));
const repository = resolve(frontend, "..");
const launcher = resolve(repository, "scripts/frontend_e2e_api.py");
const READY_TIMEOUT_MS = 60_000;
const STOP_TIMEOUT_MS = 15_000;
const STDERR_LINES = 40;

type Exit = {
  readonly code: number | null;
  readonly signal: NodeJS.Signals | null;
  /** SIGKILL was needed because SIGTERM did not stop the process in time. */
  readonly forced: boolean;
};

/** The interpreter path: AGENTSHIELD_E2E_PYTHON, relative to frontend/, or ../.venv. */
function pythonPath(): string {
  const configured = process.env.AGENTSHIELD_E2E_PYTHON?.trim();
  const python = resolve(frontend, configured || "../.venv/bin/python");
  try {
    accessSync(python, constants.X_OK);
  } catch {
    throw new Error(
      `The e2e suite needs a Python interpreter with the agentshield dependencies, but ${python} is missing or not executable. Create the repository virtual environment (uv sync) or set AGENTSHIELD_E2E_PYTHON to an interpreter path.`,
    );
  }
  return python;
}

// The launcher gets only what Python needs, so no provider credentials,
// API keys or proxy settings from this shell reach it.
function launcherEnvironment(
  token: string,
): Record<string, string | undefined> {
  const environment: Record<string, string | undefined> = {
    AGENTSHIELD_E2E_TOKEN: token,
    PYTHONUNBUFFERED: "1",
  };
  for (const name of ["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TZ"]) {
    const value = process.env[name];
    if (value !== undefined) environment[name] = value;
  }
  return environment;
}

function describeExit({ code, signal }: Pick<Exit, "code" | "signal">) {
  return signal ? `signal ${signal}` : `exit status ${code}`;
}

function waitForExit(child: ChildProcess): Promise<Exit> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return Promise.resolve({
      code: child.exitCode,
      signal: child.signalCode,
      forced: false,
    });
  }
  return new Promise((done) => {
    child.once("exit", (code, signal) => done({ code, signal, forced: false }));
  });
}

/** SIGTERM, then SIGKILL if the process is still running after 15 s. */
async function stop(child: ChildProcess): Promise<Exit> {
  const exited = waitForExit(child);
  if (child.exitCode !== null || child.signalCode !== null) return exited;
  child.kill("SIGTERM");
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<null>((done) => {
    timer = setTimeout(done, STOP_TIMEOUT_MS, null);
  });
  const result = await Promise.race([exited, late]);
  clearTimeout(timer);
  if (result) return result;
  child.kill("SIGKILL");
  return { ...(await exited), forced: true };
}

function waitForReady(child: ChildProcess, stderr: () => string) {
  return new Promise<number>((done, fail) => {
    const { stdout } = child;
    if (!stdout) throw new Error("The e2e API has no stdout pipe.");
    const lines = createInterface({ input: stdout });
    const finish = (error: Error | null, port?: number) => {
      clearTimeout(timer);
      lines.close();
      // Keep draining stdout, so the pipe can never fill and block the server.
      stdout.resume();
      child.off("exit", exited);
      child.off("error", failed);
      if (error) fail(error);
      else done(port as number);
    };
    const exited = (code: number | null, signal: NodeJS.Signals | null) =>
      finish(
        new Error(
          `The e2e API stopped before it was ready (${describeExit({ code, signal })}).${stderr()}`,
        ),
      );
    const failed = (error: Error) =>
      finish(new Error(`The e2e API could not start: ${error.message}`));
    const timer = setTimeout(
      () =>
        finish(
          new Error(
            `The e2e API printed no READY line within ${READY_TIMEOUT_MS / 1000} s.${stderr()}`,
          ),
        ),
      READY_TIMEOUT_MS,
    );
    child.once("exit", exited);
    child.once("error", failed);
    lines.once("line", (line) => {
      const match = /^READY ([1-9][0-9]{0,4})$/.exec(line);
      finish(
        match
          ? null
          : new Error(
              `The e2e API printed ${JSON.stringify(line.slice(0, 200))} instead of READY <port>.${stderr()}`,
            ),
        Number(match?.[1]),
      );
    });
  });
}

/**
 * Starts scripts/frontend_e2e_api.py on an ephemeral loopback port with a new
 * synthetic token, provides its origin and token to the tests, and stops it
 * afterwards. Fails, never skips, when the interpreter or the server is not
 * usable.
 */
export default async function setup(project: TestProject) {
  const python = pythonPath();
  const token = `e2e-${randomBytes(24).toString("hex")}`;
  const child = spawn(python, [launcher, "--port", "0"], {
    cwd: repository,
    // Next's global types require NODE_ENV in ProcessEnv; Python needs none.
    env: launcherEnvironment(token) as NodeJS.ProcessEnv,
    stdio: ["ignore", "pipe", "pipe"],
  });
  // Last resort if this process exits without running the teardown.
  const kill = () => {
    if (child.exitCode === null && child.signalCode === null) {
      child.kill("SIGKILL");
    }
  };
  process.once("exit", kill);

  const recent: string[] = [];
  if (child.stderr) {
    createInterface({ input: child.stderr }).on("line", (line) => {
      recent.push(line);
      if (recent.length > STDERR_LINES) recent.shift();
      process.stderr.write(`[e2e api] ${line}\n`);
    });
  }
  const stderr = () =>
    recent.length === 0 ? "" : `\nLast stderr lines:\n${recent.join("\n")}`;

  let port: number;
  try {
    port = await waitForReady(child, stderr);
  } catch (error) {
    await stop(child);
    process.off("exit", kill);
    throw error;
  }
  const origin = `http://127.0.0.1:${port}`;
  project.provide("apiOrigin", origin);
  project.provide("apiToken", token);
  console.log(`[e2e api] listening on ${origin}`);

  return async () => {
    const exit = await stop(child);
    process.off("exit", kill);
    if (exit.forced || exit.code !== 0) {
      throw new Error(
        `The e2e API did not exit cleanly after SIGTERM (${exit.forced ? "killed after 15 s" : describeExit(exit)}).${stderr()}`,
      );
    }
  };
}
