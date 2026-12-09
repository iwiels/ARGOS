import { describe, expect, it } from "vitest"
import { render, screen } from "@solidjs/testing-library"
import { Select } from "@/components/select"

describe("Select (DOM contract)", () => {
  it("forwards aria-label to the trigger instead of the root group", () => {
    render(() => <Select aria-label="Idioma" options={["es", "en"]} current="es" />)
    const trigger = screen.getByRole("button", { name: /Idioma/ })
    expect(trigger.getAttribute("aria-label")).toBe("Idioma")
  })
})
