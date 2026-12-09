import { execSync } from "node:child_process"
import { existsSync, readFileSync } from "node:fs"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

const scriptDirectory = dirname(fileURLToPath(import.meta.url))
const linuxArch = process.arch === "arm64" ? "arm64" : "amd64"
const linuxBinDirectory = join(scriptDirectory, "../../../argos-bin/bin", `linux-${linuxArch}`)

function workerPackageCurrent() {
  try {
    if (!existsSync(join(linuxBinDirectory, "worker.tar"))) return false
    const metadata = JSON.parse(readFileSync(join(linuxBinDirectory, "worker-image.json"), "utf8")) as {
      version?: string
    }
    const desktopPackage = JSON.parse(readFileSync(join(scriptDirectory, "../package.json"), "utf8")) as {
      version?: string
    }
    return metadata.version !== undefined && metadata.version === desktopPackage.version
  } catch {
    return false
  }
}

function dockerAvailable() {
  try {
    execSync("docker info", { stdio: "ignore", timeout: 10_000 })
    return true
  } catch {
    return false
  }
}

export function ensureLinuxWorkerPackage() {
  if (process.platform === "darwin") return
  const workerFlag = process.env.ARGOS_BUILD_LINUX_WORKER_IMAGE
  const workerRequired = process.env.ARGOS_REQUIRE_LINUX_WORKER_IMAGE === "1"
  const shouldBuild =
    workerFlag === "1" ||
    workerRequired ||
    (workerFlag !== "0" && !workerPackageCurrent() && dockerAvailable())
  if (shouldBuild) {
    try {
      execSync(`tsx ./scripts/build-worker-runtime.ts`, { stdio: "inherit" })
    } catch (error) {
      if (workerFlag === "1" || workerRequired) throw error
      process.stderr.write(
        `[worker] Linux worker image build failed; web audits stay disabled in this build. ` +
          `Build it explicitly with ARGOS_BUILD_LINUX_WORKER_IMAGE=1 pnpm --filter @argos/desktop prebuild.\n`,
      )
    }
    return
  }
  if (workerFlag !== "0" && !workerPackageCurrent()) {
    process.stderr.write(
      `[worker] No current Linux worker package and Docker is not reachable: web audits stay disabled in this build. ` +
        `Start Docker, then rebuild with ARGOS_BUILD_LINUX_WORKER_IMAGE=1 pnpm --filter @argos/desktop prebuild.\n`,
    )
  }
}
