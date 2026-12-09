# Frontend quality gate

**Status:** WARN  
**Target:** http://127.0.0.1:63678/  
**Archetype:** unspecified  
**Generated:** 2026-12-09T21:59:59.618Z  
**Duration:** 0.7s

| Fail | Warn | Info | Waived |
| ---: | ---: | ---: | ---: |
| 0 | 110 | 52 | 94 |

## Checks

| Check | Status | Duration | Findings |
| --- | --- | ---: | ---: |
| static | WARN | 0.7s | 256 |

## design-system

### WARN · direction-missing

- **Where:** project
- **What:** design/direction.json was not found. The page is being judged without a token contract.
- **Fix:** Run `node scripts/fe-direction.mjs --brief "..."` before building.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/audit/audit-list-view.tsx:175`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `rounded-[3px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/dialog-connect-provider.tsx:298`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `rounded-[1px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/dialog-connect-provider.tsx:382`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `rounded-[1px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/dialog-edit-project.tsx:312`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[10px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/dialog-edit-project.tsx:329`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[10px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/dialog-edit-project.tsx:651`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[11px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/dialog-edit-project.tsx:674`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[11px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/dialog-edit-project.tsx:697`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[11px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/dialog-edit-project.tsx:815`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `rounded-[2px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/dialog-edit-project.tsx:826`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[10px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/dialog-edit-project.tsx:834`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[10px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/dialog-release-notes.tsx:119`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `rounded-[1px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/home/scope-briefing.tsx:109`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[10px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/home/scope-briefing.tsx:113`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[10px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/home/scope-briefing.tsx:129`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[11px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/home/scope-briefing.tsx:137`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[10px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/home/scope-briefing.tsx:162`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `rounded-[3px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/home/scope-briefing.tsx:165`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[10px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/home/scope-briefing.tsx:169`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[10px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/home/scope-briefing.tsx:177`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `rounded-[3px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/home/scope-briefing.tsx:183`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[10px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/home/scope-briefing.tsx:188`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `rounded-[3px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/home/scope-briefing.tsx:208`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[10px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/session/finding/cockpit/FindingInspector.tsx:214`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[9px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

## maintainability

### WARN · typescript-any

- **Where:** `app.tsx:127`
- **What:** Explicit any type.
- **Evidence:** `retry: (failureCount, error: any) => {`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/dialog-select-model.tsx:145`
- **What:** Explicit any type.
- **Evidence:** `{...(props.triggerProps as any)}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/prompt-input/submit.test.ts:135`
- **What:** Explicit any type.
- **Evidence:** `createClient(opts: any) {`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/session/session-header.tsx:230`
- **What:** Explicit any type.
- **Evidence:** `if (p.type === "text" && typeof (p as any).text === "string") {`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/session/session-header.tsx:231`
- **What:** Explicit any type.
- **Evidence:** `text += \`${(p as any).text}\n\n\``
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `context/global-sync/bootstrap.ts:168`
- **What:** Explicit any type.
- **Evidence:** `if (typeof err === "object" && "name" in err && (err as any).name === "AbortError") return true`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `context/global-sync/bootstrap.ts:169`
- **What:** Explicit any type.
- **Evidence:** `if (typeof err === "object" && "status" in err && ((err as any).status === 499 || (err as any).status === 0)) return true`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `context/global-sync/bootstrap.ts:170`
- **What:** Explicit any type.
- **Evidence:** `if (typeof err === "object" && "code" in err && (err as any).code === "ERR_CANCELED") return true`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `context/global-sync/bootstrap.ts:329`
- **What:** Explicit any type.
- **Evidence:** `].filter(Boolean) as (() => Promise<any>)[]`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `context/global-sync/utils.test.ts:100`
- **What:** Explicit any type.
- **Evidence:** `const result = normalizeProviderList(input as any)`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `context/global-sync/utils.test.ts:72`
- **What:** Explicit any type.
- **Evidence:** `all: input.all as any,`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `context/global-sync/utils.test.ts:77`
- **What:** Explicit any type.
- **Evidence:** `all: [...result.all.values()] as any,`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `context/global.tsx:107`
- **What:** Explicit any type.
- **Evidence:** `retry: (failureCount, error: any) => {`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `context/global.tsx:51`
- **What:** Explicit any type.
- **Evidence:** `}, owner as any)`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `context/server-sync.tsx:361`
- **What:** Explicit any type.
- **Evidence:** `function processEvent(e: { name: string; details: any }) {`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `context/server-sync.tsx:406`
- **What:** Explicit any type.
- **Evidence:** `const eventBuffer: Array<{ name: string; details: any }> = []`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · important-overuse

- **Where:** `index.css:1`
- **What:** 10 !important declarations in one stylesheet.
- **Fix:** Fix specificity at the source. More than five !important declarations is a smell, not a strategy.

### WARN · important-overuse

- **Where:** `pages/reports-print.css:1`
- **What:** 32 !important declarations in one stylesheet.
- **Fix:** Fix specificity at the source. More than five !important declarations is a smell, not a strategy.

### WARN · typescript-any

- **Where:** `pages/session/file-tabs.tsx:442`
- **What:** Explicit any type.
- **Evidence:** `<ScrollView class="h-full" viewportRef={scrollSync.setViewport} onScroll={scrollSync.handleScroll as any}>`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `utils/notification-click.test.ts:6`
- **What:** Explicit any type.
- **Evidence:** `setNavigate(undefined as any)`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `utils/persist.ts:14`
- **What:** Explicit any type.
- **Evidence:** `Accessor<boolean> & { promise: undefined | Promise<any> },`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `utils/server-scope.test.ts:57`
- **What:** Explicit any type.
- **Evidence:** `expect(ServerScope.fromServerKey("sidecar" as any) as string).toBe("local")`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `utils/server-scope.test.ts:61`
- **What:** Explicit any type.
- **Evidence:** `expect(ServerScope.fromServerKey("my-server" as never, "my-server" as any) as string).toBe("local")`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `utils/server-scope.test.ts:65`
- **What:** Explicit any type.
- **Evidence:** `expect(ServerScope.fromServerKey("remote-host" as any) as string).toBe("remote-host")`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

## copy

### WARN · copy-repeated-cta

- **Where:** `components/dialog-connect-provider.tsx:1`
- **What:** Call to action "{language.t("common.continue")}" appears 3 times inside the main content.
- **Fix:** Use one label per intent. Repeating the same CTA three times makes the page feel automated.

### WARN · copy-em-dash

- **Where:** `components/session/finding/cockpit/tabs/ExecutiveReportCockpitTab.tsx:1`
- **What:** 15 em dashes in 1139 words (budget 11).
- **Fix:** Use a full stop or a colon. One em dash is punctuation; five are a cadence tic.

## primitives

### WARN · primitive-orphan-component

- **Where:** `components/dialog-edit-project.tsx:1`
- **What:** Component DialogEditProject is defined as a one-off and rendered 1 time(s); it is not in the primitive registry.
- **Evidence:** `components/dialog-edit-project.tsx · DialogEditProject`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `components/dialog-fork.tsx:1`
- **What:** Component DialogFork is defined as a one-off and rendered 1 time(s); it is not in the primitive registry.
- **Evidence:** `components/dialog-fork.tsx · DialogFork`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `components/dialog-manage-models.tsx:1`
- **What:** Component DialogManageModels is defined as a one-off and rendered 1 time(s); it is not in the primitive registry.
- **Evidence:** `components/dialog-manage-models.tsx · DialogManageModels`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `components/dialog-select-file.tsx:1`
- **What:** Component DialogSelectFile is defined as a one-off and rendered 1 time(s); it is not in the primitive registry.
- **Evidence:** `components/dialog-select-file.tsx · DialogSelectFile`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `components/dialog-select-mcp.tsx:1`
- **What:** Component DialogSelectMcp is defined as a one-off and rendered 1 time(s); it is not in the primitive registry.
- **Evidence:** `components/dialog-select-mcp.tsx · DialogSelectMcp`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `components/dialog-select-model-unpaid.tsx:1`
- **What:** Component DialogSelectModelUnpaid is defined as a one-off and rendered 1 time(s); it is not in the primitive registry.
- **Evidence:** `components/dialog-select-model-unpaid.tsx · DialogSelectModelUnpaid`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `components/dialog-select-model.tsx:1`
- **What:** Component DialogSelectModel is defined as a one-off and rendered 1 time(s); it is not in the primitive registry.
- **Evidence:** `components/dialog-select-model.tsx · DialogSelectModel`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `components/dialog-select-server.tsx:1`
- **What:** Component DialogSelectServer is defined as a one-off and rendered 1 time(s); it is not in the primitive registry.
- **Evidence:** `components/dialog-select-server.tsx · DialogSelectServer`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `components/prompt-input/composer-controls.tsx:1`
- **What:** Component ComposerPicker is defined as a one-off and rendered 1 time(s); it is not in the primitive registry.
- **Evidence:** `components/prompt-input/composer-controls.tsx · ComposerPicker`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `components/session/compliance-panel.tsx:1`
- **What:** Component CompliancePanel is defined as a one-off and rendered 1 time(s); it is not in the primitive registry.
- **Evidence:** `components/session/compliance-panel.tsx · CompliancePanel`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `context/server.tsx:1`
- **What:** Component Key is defined as a one-off and rendered 1 time(s); it is not in the primitive registry.
- **Evidence:** `context/server.tsx · Key`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `pages/ccm.tsx:1`
- **What:** Component ScoreRing is defined inside a view file and rendered 2 time(s); it is not in the primitive registry.
- **Evidence:** `pages/ccm.tsx · ScoreRing`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `pages/ccm.tsx:1`
- **What:** Component FrameworkCard is defined inside a view file and rendered 2 time(s); it is not in the primitive registry.
- **Evidence:** `pages/ccm.tsx · FrameworkCard`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `pages/ccm.tsx:1`
- **What:** Component DriftRow is defined inside a view file and rendered 2 time(s); it is not in the primitive registry.
- **Evidence:** `pages/ccm.tsx · DriftRow`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `pages/directory-layout.tsx:1`
- **What:** Component DirectoryDataProvider is defined inside a view file and rendered 2 time(s); it is not in the primitive registry.
- **Evidence:** `pages/directory-layout.tsx · DirectoryDataProvider`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `pages/error.tsx:1`
- **What:** Component ErrorPage is defined inside a view file and rendered 3 time(s); it is not in the primitive registry.
- **Evidence:** `pages/error.tsx · ErrorPage`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `pages/governance.tsx:1`
- **What:** Component IntegrityCard is defined inside a view file and rendered 2 time(s); it is not in the primitive registry.
- **Evidence:** `pages/governance.tsx · IntegrityCard`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `pages/governance.tsx:1`
- **What:** Component AgentCard is defined inside a view file and rendered 2 time(s); it is not in the primitive registry.
- **Evidence:** `pages/governance.tsx · AgentCard`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `pages/governance.tsx:1`
- **What:** Component AuditRow is defined inside a view file and rendered 2 time(s); it is not in the primitive registry.
- **Evidence:** `pages/governance.tsx · AuditRow`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `pages/home.tsx:1`
- **What:** Component HomePromptInput is defined inside a view file and rendered 2 time(s); it is not in the primitive registry.
- **Evidence:** `pages/home.tsx · HomePromptInput`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `pages/home.tsx:1`
- **What:** Component HomeDesign is defined inside a view file and rendered 2 time(s); it is not in the primitive registry.
- **Evidence:** `pages/home.tsx · HomeDesign`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `pages/layout/dialog-deeplink-confirm.tsx:1`
- **What:** Component DialogDeepLinkConfirm is defined inside a view file and rendered 2 time(s); it is not in the primitive registry.
- **Evidence:** `pages/layout/dialog-deeplink-confirm.tsx · DialogDeepLinkConfirm`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `pages/layout/sidebar-shell.tsx:1`
- **What:** Component SidebarContent is defined inside a view file and rendered 2 time(s); it is not in the primitive registry.
- **Evidence:** `pages/layout/sidebar-shell.tsx · SidebarContent`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

### WARN · primitive-orphan-component

- **Where:** `pages/layout/sidebar-shell.tsx:1`
- **What:** Component NavItem is defined inside a view file and rendered 6 time(s); it is not in the primitive registry.
- **Evidence:** `pages/layout/sidebar-shell.tsx · NavItem`
- **Fix:** Use a registered primitive with a variant. If a genuinely new primitive is needed, add a PRIM-* entry to DESIGN.md and the registry first.

## performance

### WARN · image-dimensions

- **Where:** `components/dialog-edit-project.tsx:747`
- **What:** Image has no width/height attributes.
- **Evidence:** `src()`
- **Fix:** Set width and height (or an aspect-ratio) so the browser can reserve space and avoid layout shift.

### WARN · image-dimensions

- **Where:** `components/dialog-release-notes.tsx:136`
- **What:** Image has no width/height attributes.
- **Evidence:** `feature()?.media!.src`
- **Fix:** Set width and height (or an aspect-ratio) so the browser can reserve space and avoid layout shift.

### WARN · image-dimensions

- **Where:** `components/prompt-input/image-attachments.tsx:36`
- **What:** Image has no width/height attributes.
- **Evidence:** `attachment.dataUrl`
- **Fix:** Set width and height (or an aspect-ratio) so the browser can reserve space and avoid layout shift.

## forms

### WARN · button-type

- **Where:** `components/dialog-release-notes.tsx:90`
- **What:** Button has no explicit type.
- **Evidence:** `<Button variant="contrast" size="large" onClick={handleClose}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/dialog-release-notes.tsx:94`
- **What:** Button has no explicit type.
- **Evidence:** `<Button variant="neutral" size="large" onClick={handleNext}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/dialog-release-notes.tsx:99`
- **What:** Button has no explicit type.
- **Evidence:** `<Button variant="ghost" size="small" onClick={handleDisable}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/dialog-select-directory.tsx:337`
- **What:** Button has no explicit type.
- **Evidence:** `<Button size="small" variant="ghost" onClick={() => list?.setFilter(filter())}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/dialog-select-model-unpaid.tsx:127`
- **What:** Button has no explicit type.
- **Evidence:** `<Button
            variant="ghost"
            class="w-full justify-start mt-2 px-2.5 py-2 gap-2.5 text-13-medium te`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/dialog-select-model.tsx:232`
- **What:** Button has no explicit type.
- **Evidence:** `<Button variant="ghost" class="ml-3 mt-5 mb-6 text-text-base self-start" onClick={manage}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/dialog-select-server.tsx:635`
- **What:** Button has no explicit type.
- **Evidence:** `<Button
          variant="neutral"
          icon="plus-small"
          size="large"
          onClick={props.cont`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/dialog-select-server.tsx:671`
- **What:** Button has no explicit type.
- **Evidence:** `<Button
          variant="contrast"
          size="large"
          onClick={props.controller.submitForm}
        `
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/dialog-usage-exceeded.tsx:36`
- **What:** Button has no explicit type.
- **Evidence:** `<Button variant="ghost" size="large" onClick={dismiss}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/dialog-usage-exceeded.tsx:39`
- **What:** Button has no explicit type.
- **Evidence:** `<Button variant="contrast" size="large" onClick={runAction}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/prompt-input/slash-popover.tsx:117`
- **What:** Button has no explicit type.
- **Evidence:** `<button
                    role="option"
                    id={optionId(cmd.id)}
                    aria-selected`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/prompt-input/slash-popover.tsx:68`
- **What:** Button has no explicit type.
- **Evidence:** `<button
                        role="option"
                        id={optionId(key)}
                        aria`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/prompt-input/slash-popover.tsx:88`
- **What:** Button has no explicit type.
- **Evidence:** `<button
                      role="option"
                      id={optionId(key)}
                      aria-selec`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/session/finding-import-panel.tsx:115`
- **What:** Button has no explicit type.
- **Evidence:** `<Button
          size="small"
          variant="secondary"
          aria-expanded={state.expanded}
          onCl`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/session/finding-import-panel.tsx:149`
- **What:** Button has no explicit type.
- **Evidence:** `<Button size="small" variant="secondary" disabled={state.pending || !state.file} onClick={handlePreview}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/session/finding-import-panel.tsx:183`
- **What:** Button has no explicit type.
- **Evidence:** `<Button
                  size="small"
                  variant="primary"
                  disabled={state.pending `
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/session/FindingCasesPanel.tsx:256`
- **What:** Button has no explicit type.
- **Evidence:** `<Button size="small" variant="secondary" disabled={saving()} onClick={() => void save()}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/session/FindingCasesPanel.tsx:289`
- **What:** Button has no explicit type.
- **Evidence:** `<Button
              size="small"
              variant="secondary"
              disabled={operationSaving() || !me`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/session/FindingCasesPanel.tsx:340`
- **What:** Button has no explicit type.
- **Evidence:** `<Button
              size="small"
              variant="secondary"
              disabled={operationSaving() || sel`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/session/FindingCasesPanel.tsx:440`
- **What:** Button has no explicit type.
- **Evidence:** `<Button
                      size="small"
                      variant="secondary"
                      disabled={`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/session/findings-view.tsx:288`
- **What:** Button has no explicit type.
- **Evidence:** `<Button
              variant="ghost"
              size="small"
              icon="download"
              onClick`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/session/traffic-panel.tsx:210`
- **What:** Button has no explicit type.
- **Evidence:** `<Button
              variant="ghost"
              size="small"
              icon="refresh"
              title={l`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/settings/dialog-server.tsx:137`
- **What:** Button has no explicit type.
- **Evidence:** `<Button variant="neutral" disabled={controller.formBusy()} onClick={() => dialog.close()}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/settings/dialog-server.tsx:140`
- **What:** Button has no explicit type.
- **Evidence:** `<Button variant="contrast" disabled={controller.formBusy()} onClick={controller.submitForm}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### INFO · autocomplete-missing

- **Where:** `components/audit/audit-list-view.tsx:107`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
            value={props.search}
            onInput={(e) => props.onSearch((e.target as HTMLInputElement).valu`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/dialog-edit-project.tsx:515`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
                    id="project-max-rps"
                    type="number"
                    min="0"
      `
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/dialog-edit-project.tsx:552`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
                    id="project-max-concurrency"
                    type="number"
                    min="1"`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/prompt-input.tsx:1320`
- **What:** Field has no autocomplete token.
- **Evidence:** `<Select
                    aria-label={language.t("command.model.variant.cycle")}
                    options={varian`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/prompt-input/composer-controls.tsx:127`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
                ref={props.state.searchRef}
                value={props.state.search}
                placeho`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/prompt-input/composer-controls.tsx:165`
- **What:** Field has no autocomplete token.
- **Evidence:** `<Select
          aria-label={props.state.title}
          options={props.state.options}
          current={props.sta`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/finding-import-panel.tsx:128`
- **What:** Field has no autocomplete token.
- **Evidence:** `<select
              class="h-8 rounded-sm border border-border-weaker-base bg-bg-base px-2 text-xs text-text-primary `
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/finding/cockpit/AttckFilterBar.tsx:44`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
          type="text"
          value={props.search}
          onInput={(e) => props.onSearchChange((e.target `
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/finding/cockpit/StrategistDrawer.tsx:125`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
              type="text"
              value={inputValue()}
              onInput={(e) => setInputValue((e.ta`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/finding/cockpit/tabs/ExecutiveReportCockpitTab.tsx:190`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
                  id={\`${reportId}-scope\`}
                  type="text"
                  value={scope()}
  `
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/finding/cockpit/tabs/ExecutiveReportCockpitTab.tsx:200`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
                  id={\`${reportId}-auditor\`}
                  type="text"
                  value={auditor()}`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/finding/cockpit/tabs/ExecutiveReportCockpitTab.tsx:210`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
                  id={\`${reportId}-client\`}
                  type="text"
                  value={client()}
`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/finding/cockpit/tabs/ExecutiveReportCockpitTab.tsx:220`
- **What:** Field has no autocomplete token.
- **Evidence:** `<select
                  id={\`${reportId}-classification\`}
                  value={tlp()}
                  onChang`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/FindingCasesPanel.tsx:222`
- **What:** Field has no autocomplete token.
- **Evidence:** `<select
          aria-label={language.t("findings.cases.status")}
          class="min-w-0 rounded-sm border border-b`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/FindingCasesPanel.tsx:234`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
            type="text"
            maxlength={2000}
            value={reason()}
            placeholder={la`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/FindingCasesPanel.tsx:246`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
              type="date"
              required
              value={expiry()}
              onInput={(event`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/FindingCasesPanel.tsx:268`
- **What:** Field has no autocomplete token.
- **Evidence:** `<select
                aria-label={language.t("findings.cases.mergeTarget")}
                class="min-w-0 rounded-s`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/FindingCasesPanel.tsx:282`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
                maxlength={2000}
                value={mergeReason()}
                onInput={(event) => set`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/FindingCasesPanel.tsx:333`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
                maxlength={2000}
                value={splitReason()}
                onInput={(event) => set`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/FindingCasesPanel.tsx:433`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
                        maxlength={2000}
                        value={reverseReason()}
                     `
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/session-sortable-terminal-tab.tsx:137`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
              ref={input}
              type="text"
              value={store.title}
              onInput={`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/session/traffic-panel.tsx:220`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
              type="text"
              value={state.draft.host}
              onInput={(event) => setState("d`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

## slop

### WARN · tw-backdrop-blur-no-tint

- **Where:** `components/dialog-select-model.tsx:151`
- **What:** backdrop-blur without a translucent background tint compromises contrast.
- **Evidence:** `backdrop-blur-md`
- **Fix:** Use an opaque surface token, or pair backdrop-blur with a contrast-checked bg-*/opacity tint.

### WARN · tw-backdrop-blur-no-tint

- **Where:** `components/prompt-input/slash-popover.tsx:49`
- **What:** backdrop-blur without a translucent background tint compromises contrast.
- **Evidence:** `backdrop-blur-md`
- **Fix:** Use an opaque surface token, or pair backdrop-blur with a contrast-checked bg-*/opacity tint.

### WARN · glassmorphism-default

- **Where:** `components/session/topology-canvas.css:441`
- **What:** A translucent blurred surface is used as a default card treatment.
- **Evidence:** `.topo-empty { color-mix(in srgb, var(--bg-base) 70%, transparent); backdrop-filter: blur(4px); }`
- **Fix:** Use an opaque surface token. Reserve translucency for a real overlay layer with a contrast-checked background.

## a11y

### WARN · a11y-table-semantics

- **Where:** `components/session/finding/cockpit/tabs/ExecutiveReportCockpitTab.tsx:404`
- **What:** A data table has no <caption>.
- **Evidence:** `<table aria-labelledby={\`${reportId}-matrix-heading\`} class="w-full text-left border-collapse">
                <thead>
                  <tr class="border-b `
- **Fix:** Add a <caption> and give every <th> a scope of col, row, colgroup or rowgroup.

### WARN · a11y-table-semantics

- **Where:** `components/session/finding/cockpit/tabs/ExecutiveReportCockpitTab.tsx:404`
- **What:** 7 <th> element(s) have no scope attribute.
- **Fix:** Add a <caption> and give every <th> a scope of col, row, colgroup or rowgroup.

## code

### WARN · test-queryselector

- **Where:** `pages/session/helpers.test.ts:111`
- **What:** A test queries the DOM by selector or id instead of role/label/text.
- **Evidence:** `const terminal = document.querySelector('[data-component="terminal"]') as HTMLElement`
- **Fix:** Query by accessible role, label or text (getByRole, getByLabelText) so tests survive refactors and reflect user behavior.

### WARN · test-queryselector

- **Where:** `theme-preload.test.ts:65`
- **What:** A test queries the DOM by selector or id instead of role/label/text.
- **Evidence:** `expect(document.querySelector('meta[name="theme-color"]')?.getAttribute("content")).toBe("#fafafa")`
- **Fix:** Query by accessible role, label or text (getByRole, getByLabelText) so tests survive refactors and reflect user behavior.

### WARN · test-queryselector

- **Where:** `theme-preload.test.ts:69`
- **What:** A test queries the DOM by selector or id instead of role/label/text.
- **Evidence:** `expect(document.querySelector('meta[name="theme-color"]')?.getAttribute("content")).toBe("#121212")`
- **Fix:** Query by accessible role, label or text (getByRole, getByLabelText) so tests survive refactors and reflect user behavior.

## traceability

### INFO · trace-missing-marker

- **Where:** `components/audit-ui.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/audit/audit-list-view.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/debug-bar.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-command-palette.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-connect-provider.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-custom-provider-form.ts:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-custom-provider.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-edit-project.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-fork.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-manage-models.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-release-notes.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-select-directory.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-select-file.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-select-mcp.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-select-model-unpaid.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-select-model.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-select-provider.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-select-server.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog-usage-exceeded.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/directory-picker-policy.ts:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/directory-picker.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/file-tree.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/home/group-sessions.ts:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/home/index.ts:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

## meta

### WARN · report-truncated

- **Where:** project
- **What:** More than 250 findings; only the first 250 are shown.
- **Fix:** Fix the highest-severity findings first, then re-run with --max-findings.

## Waived

| Rule | Where | Reason |
| --- | --- | --- |
| focus-container-wrapper | components/audit/audit-list-view.tsx:129 | Sampled focusable containers are labelled scrollable regions (role=region) and dialog keyboard-management surfaces, where an enlarged focus stop is the intended pattern. |
| copy-buzzword | components/audit/audit-list-view.tsx:165 | Sampled hits match Tailwind token class substrings such as bg-bg-elevated inside class strings, not user-facing copy. |
| hydration-render-hazard | components/dialog-connect-provider.tsx:159 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| a11y-autofocus | components/dialog-connect-provider.tsx:446 | Autofocus sites are modal-dialog first-field focus management (APG dialog pattern) and dialog listbox containers that manage focus themselves. |
| a11y-autofocus | components/dialog-connect-provider.tsx:507 | Autofocus sites are modal-dialog first-field focus management (APG dialog pattern) and dialog listbox containers that manage focus themselves. |
| a11y-autofocus | components/dialog-connect-provider.tsx:600 | Autofocus sites are modal-dialog first-field focus management (APG dialog pattern) and dialog listbox containers that manage focus themselves. |
| focus-container-wrapper | components/dialog-connect-provider.tsx:600 | Sampled focusable containers are labelled scrollable regions (role=region) and dialog keyboard-management surfaces, where an enlarged focus stop is the intended pattern. |
| a11y-autofocus | components/dialog-custom-provider.tsx:187 | Autofocus sites are modal-dialog first-field focus management (APG dialog pattern) and dialog listbox containers that manage focus themselves. |
| a11y-title-tooltip | components/dialog-edit-project.tsx:398 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/dialog-edit-project.tsx:440 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/dialog-edit-project.tsx:487 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-autofocus | components/dialog-edit-project.tsx:618 | Autofocus sites are modal-dialog first-field focus management (APG dialog pattern) and dialog listbox containers that manage focus themselves. |
| a11y-autofocus | components/dialog-release-notes.tsx:70 | Autofocus sites are modal-dialog first-field focus management (APG dialog pattern) and dialog listbox containers that manage focus themselves. |
| focus-container-wrapper | components/dialog-release-notes.tsx:70 | Sampled focusable containers are labelled scrollable regions (role=region) and dialog keyboard-management surfaces, where an enlarged focus stop is the intended pattern. |
| hook-in-condition | components/dialog-select-model-unpaid.tsx:17 | Sampled sites call Solid context hooks (useLocal/useSync/useServerSDK), not React hooks; Solid reactive primitives are valid in these scopes. |
| hook-in-condition | components/dialog-select-model.tsx:28 | Sampled sites call Solid context hooks (useLocal/useSync/useServerSDK), not React hooks; Solid reactive primitives are valid in these scopes. |
| a11y-autofocus | components/dialog-select-server.tsx:121 | Autofocus sites are modal-dialog first-field focus management (APG dialog pattern) and dialog listbox containers that manage focus themselves. |
| localhost-hardcoded | components/directory-picker.test.ts:12 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | components/directory-picker.test.ts:7 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | components/home/runtime-label.test.ts:11 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | components/home/runtime-label.test.ts:22 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| hydration-render-hazard | components/home/scope-briefing.tsx:67 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| hydration-render-hazard | components/prompt-input.tsx:317 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| localhost-hardcoded | components/prompt-input/submit.test.ts:134 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| a11y-title-tooltip | components/session/compliance-panel.tsx:221 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/session/compliance-panel.tsx:265 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/session/compliance-panel.tsx:273 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/session/compliance-panel.tsx:282 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/session/compliance-panel.tsx:291 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/session/compliance-panel.tsx:306 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| copy-buzzword | components/session/compliance-panel.tsx:579 | Sampled hits match Tailwind token class substrings such as bg-bg-elevated inside class strings, not user-facing copy. |
| a11y-title-tooltip | components/session/finding/cockpit/AttckFilterBar.tsx:21 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/session/finding/cockpit/CockpitHeaderBar.tsx:104 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| hydration-render-hazard | components/session/finding/cockpit/CockpitHeaderBar.tsx:53 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| copy-buzzword | components/session/finding/cockpit/CockpitHeaderBar.tsx:69 | Sampled hits match Tailwind token class substrings such as bg-bg-elevated inside class strings, not user-facing copy. |
| a11y-title-tooltip | components/session/finding/cockpit/CockpitHeaderBar.tsx:90 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/session/finding/cockpit/FindingCompactCard.tsx:109 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/session/finding/cockpit/FindingCompactCard.tsx:91 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/session/finding/cockpit/FindingInspector.tsx:110 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/session/finding/cockpit/FindingInspector.tsx:143 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/session/finding/cockpit/FindingInspector.tsx:208 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| copy-buzzword | components/session/finding/cockpit/FindingInspector.tsx:208 | Sampled hits match Tailwind token class substrings such as bg-bg-elevated inside class strings, not user-facing copy. |
| copy-buzzword | components/session/finding/cockpit/FindingInspector.tsx:356 | Sampled hits match Tailwind token class substrings such as bg-bg-elevated inside class strings, not user-facing copy. |
| a11y-title-tooltip | components/session/finding/cockpit/StrategistDrawer.tsx:133 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/session/finding/cockpit/StrategistDrawer.tsx:43 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| copy-buzzword | components/session/finding/cockpit/tabs/ComplianceCockpitTab.tsx:172 | Sampled hits match Tailwind token class substrings such as bg-bg-elevated inside class strings, not user-facing copy. |
| a11y-title-tooltip | components/session/finding/cockpit/tabs/ComplianceCockpitTab.tsx:248 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| copy-buzzword | components/session/finding/cockpit/tabs/ComplianceCockpitTab.tsx:248 | Sampled hits match Tailwind token class substrings such as bg-bg-elevated inside class strings, not user-facing copy. |
| hydration-render-hazard | components/session/finding/cockpit/tabs/ExecutiveReportCockpitTab.tsx:46 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| hydration-render-hazard | components/session/FindingCasesPanel.tsx:182 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| copy-buzzword | components/session/findings-view.tsx:259 | Sampled hits match Tailwind token class substrings such as bg-bg-elevated inside class strings, not user-facing copy. |
| hydration-render-hazard | components/session/findings-view.tsx:46 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| a11y-title-tooltip | components/session/panel-ui.tsx:118 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| localhost-hardcoded | components/session/security-findings-api.test.ts:90 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| a11y-title-tooltip | components/session/session-header.tsx:254 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| infinite-motion | components/session/topology-canvas.css:101 | Remaining infinite animations signal live state (topology flow, HUD live dot, update spinner) and are covered by the global prefers-reduced-motion kill-switch in app/ui styles. |
| infinite-motion | components/session/topology-canvas.css:337 | Remaining infinite animations signal live state (topology flow, HUD live dot, update spinner) and are covered by the global prefers-reduced-motion kill-switch in app/ui styles. |
| focus-container-wrapper | components/session/topology-canvas.tsx:235 | Sampled focusable containers are labelled scrollable regions (role=region) and dialog keyboard-management surfaces, where an enlarged focus stop is the intended pattern. |
| a11y-title-tooltip | components/session/topology-canvas.tsx:515 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| copy-buzzword | components/session/traffic-panel.tsx:210 | Sampled hits match Tailwind token class substrings such as bg-bg-elevated inside class strings, not user-facing copy. |
| a11y-autofocus | components/settings/dialog-server.tsx:67 | Autofocus sites are modal-dialog first-field focus management (APG dialog pattern) and dialog listbox containers that manage focus themselves. |
| hook-in-condition | context/server-sync.tsx:77 | Sampled sites call Solid context hooks (useLocal/useSync/useServerSDK), not React hooks; Solid reactive primitives are valid in these scopes. |
| localhost-hardcoded | context/server.test.ts:194 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | context/server.test.ts:72 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | context/server.test.ts:75 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | context/server.test.ts:78 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | context/server.test.ts:83 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | context/server.test.ts:88 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | entry.tsx:124 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| hook-in-condition | hooks/use-audit-findings.ts:54 | Sampled sites call Solid context hooks (useLocal/useSync/useServerSDK), not React hooks; Solid reactive primitives are valid in these scopes. |
| hook-in-condition | hooks/use-audit-findings.ts:58 | Sampled sites call Solid context hooks (useLocal/useSync/useServerSDK), not React hooks; Solid reactive primitives are valid in these scopes. |
| localhost-hardcoded | i18n/ar.ts:290 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | i18n/br.ts:291 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | i18n/bs.ts:317 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | i18n/da.ts:315 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | i18n/de.ts:296 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | i18n/en.ts:353 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | i18n/es.ts:333 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | i18n/fr.ts:291 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | i18n/ja.ts:289 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | i18n/ko.ts:289 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| localhost-hardcoded | i18n/no.ts:319 | The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers. |
| infinite-motion | index.css:363 | Remaining infinite animations signal live state (topology flow, HUD live dot, update spinner) and are covered by the global prefers-reduced-motion kill-switch in app/ui styles. |
| a11y-title-tooltip | pages/ccm.tsx:73 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| hydration-render-hazard | pages/governance.tsx:248 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| hydration-render-hazard | pages/layout.tsx:309 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| hydration-render-hazard | pages/layout/sidebar-shell.tsx:166 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| target-blank | pages/layout/sidebar-shell.tsx:85 | The only flagged anchor already carries rel="noopener noreferrer" on the following line (verified at sidebar-shell.tsx:86). |
| hook-in-condition | pages/reports.tsx:500 | Sampled sites call Solid context hooks (useLocal/useSync/useServerSDK), not React hooks; Solid reactive primitives are valid in these scopes. |
| hydration-render-hazard | pages/reports.tsx:540 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| hydration-render-hazard | pages/session.tsx:140 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| hydration-render-hazard | pages/session/message-timeline.tsx:478 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| copy-buzzword | pages/session/session-side-panel.tsx:648 | Sampled hits match Tailwind token class substrings such as bg-bg-elevated inside class strings, not user-facing copy. |
| a11y-autofocus | pages/session/terminal-panel.tsx:365 | Autofocus sites are modal-dialog first-field focus management (APG dialog pattern) and dialog listbox containers that manage focus themselves. |

