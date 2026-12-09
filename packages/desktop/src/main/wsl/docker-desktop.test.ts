import { expect, test } from "bun:test"
import { join } from "node:path"
import { dockerDesktopCandidates, pickDockerDesktopPath } from "./docker-desktop"

test("builds Docker Desktop candidates from Windows program directories", () => {
  const candidates = dockerDesktopCandidates({
    ProgramFiles: "C:\\Program Files\\",
    "ProgramFiles(x86)": "C:\\Program Files (x86)",
    LocalAppData: "C:\\Users\\test\\AppData\\Local",
  })
  expect(candidates).toContain(join("C:\\Program Files", "Docker", "Docker", "Docker Desktop.exe"))
  expect(candidates).toContain(join("C:\\Program Files (x86)", "Docker", "Docker", "Docker Desktop.exe"))
  expect(candidates).toContain(
    join("C:\\Users\\test\\AppData\\Local", "Programs", "DockerDesktop", "Docker Desktop.exe"),
  )
})

test("deduplicates candidates when program directories overlap", () => {
  const candidates = dockerDesktopCandidates({
    ProgramFiles: "C:\\Program Files",
    "ProgramFiles(x86)": "C:\\Program Files",
  })
  expect(new Set(candidates).size).toBe(candidates.length)
})

test("picks the first existing candidate and null when none exist", () => {
  const candidates = ["C:\\a\\Docker Desktop.exe", "C:\\b\\Docker Desktop.exe"]
  expect(pickDockerDesktopPath(candidates, (path) => path.startsWith("C:\\b"))).toBe("C:\\b\\Docker Desktop.exe")
  expect(pickDockerDesktopPath(candidates, () => false)).toBeNull()
  expect(pickDockerDesktopPath([], () => true)).toBeNull()
})
