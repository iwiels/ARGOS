import { execSync } from "node:child_process"
import { resolveChannel } from "./utils"
import { ensureServerBundle } from "./ensure-server-bundle"
import { ensureLinuxWorkerPackage } from "./ensure-worker-package"

ensureServerBundle()

const channel = resolveChannel()
execSync(`tsx ./scripts/copy-icons.ts ${channel}`, { stdio: "inherit" })
execSync(`tsx ./scripts/copy-metainfo.ts ${channel}`, { stdio: "inherit" })
execSync(`tsx ./scripts/build-go-binaries.ts`, { stdio: "inherit" })
ensureLinuxWorkerPackage()
execSync(`tsx ./scripts/build-linux-runtime.ts`, { stdio: "inherit" })
execSync(`tsx ./scripts/build-core-scripts.ts`, { stdio: "inherit" })
