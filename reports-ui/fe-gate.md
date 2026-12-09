# Frontend quality gate

**Status:** WARN  
**Target:** http://127.0.0.1:15048/  
**Archetype:** unspecified  
**Generated:** 2026-12-09T22:00:00.781Z  
**Duration:** 0.3s

| Fail | Warn | Info | Waived |
| ---: | ---: | ---: | ---: |
| 0 | 53 | 33 | 16 |

## Checks

| Check | Status | Duration | Findings |
| --- | --- | ---: | ---: |
| static | WARN | 0.3s | 98 |

## design-system

### WARN · direction-missing

- **Where:** project
- **What:** design/direction.json was not found. The page is being judged without a token contract.
- **Fix:** Run `node scripts/fe-direction.mjs --brief "..."` before building.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/basic-tool.tsx:413`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[11px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/basic-tool.tsx:417`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[11px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/message-part-tools.tsx:213`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[11px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/message-part-tools.tsx:245`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[10px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

### WARN · tw-arbitrary-spacing-type

- **Where:** `components/message-part-tools.tsx:253`
- **What:** Arbitrary spacing, radius, or type measurement outside the token scale.
- **Evidence:** `text-[11px]`
- **Fix:** Map the value to the --spacing or --text-* scale in @theme.

## performance

### WARN · image-dimensions

- **Where:** `components/app-icon.tsx:73`
- **What:** Image has no width/height attributes.
- **Evidence:** `themed[local.id]?.[mode()] ?? icons[local.id]`
- **Fix:** Set width and height (or an aspect-ratio) so the browser can reserve space and avoid layout shift.

### WARN · image-dimensions

- **Where:** `components/avatar.tsx:55`
- **What:** Image has no width/height attributes.
- **Evidence:** `src()`
- **Fix:** Set width and height (or an aspect-ratio) so the browser can reserve space and avoid layout shift.

### WARN · image-dimensions

- **Where:** `components/file-media.tsx:207`
- **What:** Image has no width/height attributes.
- **Evidence:** `value()`
- **Fix:** Set width and height (or an aspect-ratio) so the browser can reserve space and avoid layout shift.

### WARN · image-dimensions

- **Where:** `components/file-media.tsx:237`
- **What:** Image has no width/height attributes.
- **Evidence:** `value()`
- **Fix:** Set width and height (or an aspect-ratio) so the browser can reserve space and avoid layout shift.

### WARN · image-dimensions

- **Where:** `components/image-preview.tsx:26`
- **What:** Image has no width/height attributes.
- **Evidence:** `props.src`
- **Fix:** Set width and height (or an aspect-ratio) so the browser can reserve space and avoid layout shift.

### WARN · image-dimensions

- **Where:** `components/message-part.tsx:958`
- **What:** Image has no width/height attributes.
- **Evidence:** `file.url`
- **Fix:** Set width and height (or an aspect-ratio) so the browser can reserve space and avoid layout shift.

### WARN · image-dimensions

- **Where:** `components/project-avatar.tsx:67`
- **What:** Image has no width/height attributes.
- **Evidence:** `value()`
- **Fix:** Set width and height (or an aspect-ratio) so the browser can reserve space and avoid layout shift.

## layout

### WARN · zindex-chaos

- **Where:** `components/avatar.css:61`
- **What:** 9 distinct z-index values are in use.
- **Evidence:** `1, 100, 50, 10, 0, 60, 1000, 2, 3`
- **Fix:** Define a small layer scale in tokens. Values above 10 usually mean two components are fighting.

### WARN · zindex-chaos

- **Where:** `components/message-nav.css:106`
- **What:** A z-index of 1000 or higher is used.
- **Evidence:** `z-index: 1000`
- **Fix:** Define a small layer scale in tokens. Values above 10 usually mean two components are fighting.

## maintainability

### WARN · typescript-any

- **Where:** `components/basic-tool.tsx:21`
- **What:** Explicit any type.
- **Evidence:** `const isTriggerTitle = (val: any): val is TriggerTitle => {`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/file-media.tsx:133`
- **What:** Explicit any type.
- **Evidence:** `return svgTextFromValue(media.current as any)`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/file-media.tsx:138`
- **What:** Explicit any type.
- **Evidence:** `return dataUrlFromMediaValue(media.current as any, "svg")`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/file-media.tsx:144`
- **What:** Explicit any type.
- **Evidence:** `if (!hasMediaValue(media.current as any)) return`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/file-media.tsx:44`
- **What:** Explicit any type.
- **Evidence:** `return isBinaryContent(media.current as any)`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/file-media.tsx:56`
- **What:** Explicit any type.
- **Evidence:** `return !hasMediaValue(media.after as any) && hasMediaValue(media.before as any)`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/file-media.tsx:87`
- **What:** Explicit any type.
- **Evidence:** `const src = dataUrlFromMediaValue(result as any, input.kind)`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/line-comment-annotations.tsx:140`
- **What:** Explicit any type.
- **Evidence:** `onClick={view().onClick as any}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/line-comment-annotations.tsx:141`
- **What:** Explicit any type.
- **Evidence:** `onMouseEnter={view().onMouseEnter as any}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/line-comment.tsx:104`
- **What:** Explicit any type.
- **Evidence:** `on:focusout={props.onPopoverFocusOut as any}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/line-comment.tsx:119`
- **What:** Explicit any type.
- **Evidence:** `on:click={props.onClick as any}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/line-comment.tsx:120`
- **What:** Explicit any type.
- **Evidence:** `on:mouseenter={props.onMouseEnter as any}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/line-comment.tsx:121`
- **What:** Explicit any type.
- **Evidence:** `on:focusout={props.onPopoverFocusOut as any}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/line-comment.tsx:410`
- **What:** Explicit any type.
- **Evidence:** `on:mousedown={hold as any}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/line-comment.tsx:411`
- **What:** Explicit any type.
- **Evidence:** `on:click={click(split.onCancel) as any}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/line-comment.tsx:420`
- **What:** Explicit any type.
- **Evidence:** `on:mousedown={hold as any}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/line-comment.tsx:421`
- **What:** Explicit any type.
- **Evidence:** `on:click={click(submit) as any}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/line-comment.tsx:87`
- **What:** Explicit any type.
- **Evidence:** `on:click={props.onClick as any}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/line-comment.tsx:88`
- **What:** Explicit any type.
- **Evidence:** `on:mouseenter={props.onMouseEnter as any}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · important-overuse

- **Where:** `components/list.css:1`
- **What:** 6 !important declarations in one stylesheet.
- **Fix:** Fix specificity at the source. More than five !important declarations is a smell, not a strategy.

### WARN · typescript-any

- **Where:** `components/message-part.tsx:1149`
- **What:** Explicit any type.
- **Evidence:** `<Match when={part().state.status === "error" && (part().state as any).error}>`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/message-part.tsx:208`
- **What:** Explicit any type.
- **Evidence:** `input: any = {},`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/message-part.tsx:304`
- **What:** Explicit any type.
- **Evidence:** `let icon: any = "mcp"`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/popover.tsx:144`
- **What:** Explicit any type.
- **Evidence:** `{...(local.triggerProps as any)}`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · typescript-any

- **Where:** `components/scroll-view.tsx:200`
- **What:** Explicit any type.
- **Evidence:** `if (typeof events.onScroll === "function") events.onScroll(e as any)`
- **Fix:** Use a real type, unknown plus a narrowing guard, or a generic. any removes the reason to use TypeScript.

### WARN · important-overuse

- **Where:** `components/text-reveal.css:1`
- **What:** 6 !important declarations in one stylesheet.
- **Fix:** Fix specificity at the source. More than five !important declarations is a smell, not a strategy.

## forms

### WARN · button-type

- **Where:** `components/line-comment.tsx:428`
- **What:** Button has no explicit type.
- **Evidence:** `<Button size="small" variant="ghost" onClick={split.onCancel}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/line-comment.tsx:431`
- **What:** Button has no explicit type.
- **Evidence:** `<Button size="small" variant="primary" disabled={split.value.trim().length === 0} onClick={submit}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/message-nav.tsx:53`
- **What:** Button has no explicit type.
- **Evidence:** `<button data-slot="message-nav-message-button" onClick={handleClick} onKeyDown={handleKeyPress}>`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/session-review.tsx:568`
- **What:** Button has no explicit type.
- **Evidence:** `<Button
                                        size="normal"
                                        variant="seconda`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/toast.tsx:122`
- **What:** Button has no explicit type.
- **Evidence:** `<Button
              variant={action.variant === "secondary" ? "ghost" : "primary"}
              size="small"
     `
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### WARN · button-type

- **Where:** `components/tool-error-card.tsx:133`
- **What:** Button has no explicit type.
- **Evidence:** `<button
                    onClick={(e) => {
                      e.stopPropagation()
                      void co`
- **Fix:** Set type="button" for non-submit actions and type="submit" explicitly inside forms.

### INFO · autocomplete-missing

- **Where:** `components/file-search.tsx:30`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
          ref={props.setInput}
          placeholder={i18n.t("ui.fileSearch.placeholder")}
          aria-labe`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/inline-input.tsx:68`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
            {...inputProps}
            type={inputProps.type ?? "text"}
            disabled={local.disabled}`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/line-comment.tsx:312`
- **What:** Field has no autocomplete token.
- **Evidence:** `<textarea
          ref={(el) => {
            refs.textarea = el
          }}
          data-slot="line-comment-tex`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/text-input.tsx:46`
- **What:** Field has no autocomplete token.
- **Evidence:** `<input
          {...inputProps}
          type={inputProps.type ?? "text"}
          disabled={local.disabled}
    `
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

### INFO · autocomplete-missing

- **Where:** `components/textarea.tsx:22`
- **What:** Field has no autocomplete token.
- **Evidence:** `<textarea
        {...textareaProps}
        rows={local.rows ?? 3}
        disabled={local.disabled}
        aria-i`
- **Fix:** Add autocomplete tokens (email, name, organization, one-time-code) so browsers can help.

## a11y

### WARN · target-blank

- **Where:** `components/markdown.tsx:172`
- **What:** New-tab link has no rel=noopener.
- **Evidence:** `link.target = "_blank"`
- **Fix:** Add rel="noopener noreferrer" to every external link that opens a new tab.

### WARN · target-blank

- **Where:** `components/message-part-tools.tsx:225`
- **What:** New-tab link has no rel=noopener.
- **Evidence:** `target="_blank"`
- **Fix:** Add rel="noopener noreferrer" to every external link that opens a new tab.

## primitives

### WARN · primitive-role-bypass

- **Where:** `components/message-nav.tsx:41`
- **What:** <div role="button"> reimplements a native or registered primitive.
- **Evidence:** `<div
                    data-slot="message-nav-tick-button"
                    data-active={message.id === local.cur`
- **Fix:** Use the registered primitive. Wrapper elements with ARIA roles duplicate focus management, keyboard behavior and state semantics.

## motion

### WARN · content-hidden-at-rest

- **Where:** `components/select.css:284`
- **What:** A non-hidden selector is invisible at rest with no animation to reveal it.
- **Evidence:** `[data-slot="select-listbox"]
  [data-component="menu-item"]:not([data-selected])
  [data-slot="menu-item-indicator"]
  svg { visibility: hidden; }`
- **Fix:** Do not hide content behind an animation that may never run. Render it visible; animate the entrance without removing access.

### WARN · transition-all

- **Where:** `components/tabs.css:254`
- **What:** All properties are transitioned.
- **Evidence:** `[data-component="tabs"][data-variant="dossier"][data-orientation="horizontal"] [data-slot="tabs-trigger-wrapper"] { transition: all 120ms ease-out; }`
- **Fix:** Name the properties that change. `transition: all` creates accidental motion and layout thrash.

## slop

### WARN · ai-indigo-palette

- **Where:** `styles/theme.css:343`
- **What:** 2 indigo/violet accent value(s) found.
- **Evidence:** `#c084fc, #7c3aed`
- **Fix:** Choose an accent with a point of view. If indigo is genuinely the brand, document it in DESIGN.md and waive this rule.

## waivers

### INFO · waiver-stale

- **Where:** project
- **What:** Waiver for "localhost-hardcoded" did not match any finding.
- **Evidence:** `The Electron renderer talks to the local Argos sidecar by design (127.0.0.1/localhost); sampled hits are test fixtures with fake local servers.`
- **Fix:** Remove the stale waiver or correct its rule/file/value.

### INFO · waiver-stale

- **Where:** project
- **What:** Waiver for "copy-buzzword" did not match any finding.
- **Evidence:** `Sampled hits match Tailwind token class substrings such as bg-bg-elevated inside class strings, not user-facing copy.`
- **Fix:** Remove the stale waiver or correct its rule/file/value.

### INFO · waiver-stale

- **Where:** project
- **What:** Waiver for "hook-in-condition" did not match any finding.
- **Evidence:** `Sampled sites call Solid context hooks (useLocal/useSync/useServerSDK), not React hooks; Solid reactive primitives are valid in these scopes.`
- **Fix:** Remove the stale waiver or correct its rule/file/value.

### INFO · waiver-stale

- **Where:** project
- **What:** Waiver for "target-blank" did not match any finding.
- **Evidence:** `The only flagged anchor already carries rel="noopener noreferrer" on the following line (verified at sidebar-shell.tsx:86).`
- **Fix:** Remove the stale waiver or correct its rule/file/value.

## traceability

### INFO · trace-missing-marker

- **Where:** `components/accordion.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/animated-number.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/app-icon.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/app-icons/types.ts:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/apply-patch-file.ts:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/argos-logo.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/avatar.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/badge.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/basic-tool.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/button.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/card.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/checkbox.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/collapsible.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/context-menu.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dialog.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/diff-changes.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dock-prompt.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dock-surface.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/dropdown-menu.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/favicon.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/field.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/file-icon.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/file-icons/types.ts:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

### INFO · trace-missing-marker

- **Where:** `components/file-media.tsx:1`
- **What:** No REQ-* marker in this source file.
- **Fix:** Add a short comment naming the REQ-* the file implements. It makes review and blast-radius analysis possible.

## Waived

| Rule | Where | Reason |
| --- | --- | --- |
| a11y-title-tooltip | components/basic-tool.tsx:212 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/basic-tool.tsx:233 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-autofocus | components/list.tsx:295 | Autofocus sites are modal-dialog first-field focus management (APG dialog pattern) and dialog listbox containers that manage focus themselves. |
| focus-container-wrapper | components/message-nav.tsx:41 | Sampled focusable containers are labelled scrollable regions (role=region) and dialog keyboard-management surfaces, where an enlarged focus stop is the intended pattern. |
| a11y-title-tooltip | components/message-part-tools.tsx:222 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/message-part.tsx:837 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/message-part.tsx:841 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/message-part.tsx:940 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| infinite-motion | components/project-avatar.css:115 | Remaining infinite animations signal live state (topology flow, HUD live dot, update spinner) and are covered by the global prefers-reduced-motion kill-switch in app/ui styles. |
| hydration-render-hazard | components/session-retry.tsx:21 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| infinite-motion | components/text-shimmer.css:62 | Remaining infinite animations signal live state (topology flow, HUD live dot, update spinner) and are covered by the global prefers-reduced-motion kill-switch in app/ui styles. |
| a11y-title-tooltip | components/tool-error-card.tsx:107 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| a11y-title-tooltip | components/tool-error-card.tsx:133 | Sampled title attributes on controls are supplementary tooltips with names from aria-label or visible text (verified on remove-item and copy buttons); informational titles on truncated text (e.g. tool subtitles) remain a known P2. |
| infinite-motion | components/typewriter.css:13 | Remaining infinite animations signal live state (topology flow, HUD live dot, update spinner) and are covered by the global prefers-reduced-motion kill-switch in app/ui styles. |
| hydration-render-hazard | components/typewriter.tsx:23 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |
| hydration-render-hazard | context/dialog.tsx:108 | Argos renderer is CSR SolidJS inside Electron with no SSR or hydration; Date.now() during render cannot produce a hydration mismatch. |

