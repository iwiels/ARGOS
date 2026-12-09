import { spawn } from "node:child_process"
import { existsSync } from "node:fs"
import { join } from "node:path"

export type DockerDesktopResult = {
  installed: boolean
  started: boolean
  path: string | null
  error: string | null
}

export function dockerDesktopCandidates(env: NodeJS.ProcessEnv = process.env) {
  const roots = [env.ProgramFiles, env["ProgramFiles(x86)"], env.LocalAppData]
    .filter((value): value is string => Boolean(value))
    .map((value) => value.replace(/[\\/]+$/, ""))
  return [...new Set(roots.flatMap((root) => [join(root, "Docker", "Docker", "Docker Desktop.exe"), join(root, "Programs", "DockerDesktop", "Docker Desktop.exe"), join(root, "DockerDesktop", "Docker Desktop.exe")]))]
}

export function pickDockerDesktopPath(candidates: string[], exists: (path: string) => boolean = existsSync) {
  return candidates.find((candidate) => exists(candidate)) ?? null
}

export function findDockerDesktopPath(env: NodeJS.ProcessEnv = process.env) {
  return pickDockerDesktopPath(dockerDesktopCandidates(env))
}

function runPowerShell(script: string, timeoutMs: number) {
  return new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve, reject) => {
    const child = spawn(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
      { stdio: ["ignore", "pipe", "pipe"], windowsHide: true },
    )
    let stdout = ""
    let stderr = ""
    const timer = setTimeout(() => child.kill(), timeoutMs)
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString()
    })
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString()
    })
    child.once("error", (error) => {
      clearTimeout(timer)
      reject(error)
    })
    child.once("exit", (code) => {
      clearTimeout(timer)
      resolve({ code, stdout, stderr })
    })
  })
}

async function isDockerDesktopRunning() {
  try {
    const result = await runPowerShell(
      "(Get-Process -Name 'Docker Desktop' -ErrorAction SilentlyContinue | Measure-Object).Count",
      10_000,
    )
    return result.code === 0 && Number.parseInt(result.stdout.trim(), 10) > 0
  } catch {
    return false
  }
}

export async function startDockerDesktop(): Promise<DockerDesktopResult> {
  if (process.platform !== "win32") {
    return { installed: false, started: false, path: null, error: "Docker Desktop is only available on Windows" }
  }
  const path = findDockerDesktopPath()
  if (!path) return { installed: false, started: false, path: null, error: null }
  if (await isDockerDesktopRunning()) return { installed: true, started: false, path, error: null }
  const child = spawn(path, [], { detached: true, stdio: "ignore", windowsHide: false })
  child.unref()
  return { installed: true, started: true, path, error: null }
}

export async function installDockerDesktop(): Promise<DockerDesktopResult> {
  if (process.platform !== "win32") {
    return { installed: false, started: false, path: null, error: "Docker Desktop is only available on Windows" }
  }
  const existing = findDockerDesktopPath()
  if (existing) return startDockerDesktop()
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) { throw 'winget is not available on this Windows installation' }",
    "$process = Start-Process -FilePath 'winget.exe' -Verb RunAs -Wait -PassThru -ArgumentList @('install','-e','--id','Docker.DockerDesktop','--accept-package-agreements','--accept-source-agreements')",
    "if ($null -ne $process.ExitCode) { exit $process.ExitCode }",
  ].join("; ")
  try {
    const result = await runPowerShell(script, 15 * 60_000)
    if (result.code !== 0) {
      return {
        installed: false,
        started: false,
        path: null,
        error: (result.stderr.trim() || result.stdout.trim() || `winget exited with code ${result.code ?? "unknown"}`).slice(0, 500),
      }
    }
  } catch (error) {
    return {
      installed: false,
      started: false,
      path: null,
      error: error instanceof Error ? error.message : String(error),
    }
  }
  const installed = findDockerDesktopPath()
  if (!installed) {
    return {
      installed: false,
      started: false,
      path: null,
      error: "Docker Desktop installation finished but its executable was not found",
    }
  }
  return startDockerDesktop()
}
