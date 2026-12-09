# Argos Desktop — Diseño (frontend)

> Baseline 2026-12-09 desde el código real. Los tokens NO se generan con `fe-direction`:
> la fuente de verdad existente es `packages/ui/src/styles/theme.css`
> (puente Tailwind generado a `styles/tailwind/colors.css` desde `script/tokens.json`
> con `bun --cwd packages/ui generate:tailwind`, vigilado por `script/audit-tokens.ts`).
> Crear un `design/tokens.css` paralelo crearía una segunda fuente de verdad: desviación
> registrada respecto al engine Papel, consciente y motivada por el repo.

## Dirección aplicada (existente)

- **Arquetipo**: app SaaS/consola técnica de escritorio ("Operate Cockpit"), dark por defecto.
- **Paleta semántica**: `--bg-base/surface/elevated`, `--text-primary/secondary/tertiary`,
  `--border-default/strong`, `--accent` (verde), `--danger`, `--focus-ring`,
  severidades `--severity-{bg,fg,border}-{critical,high,medium,low,info}`,
  estados `--state-fg-{success,warning,danger}`. Todo par texto/fondo auditado a AA
  en ambos temas por `packages/ui/script/audit-contrast.ts` (0 violaciones 2026-12-09).
- **Tema**: `:root`/`[data-color-scheme="dark"]` y `.light`/`[data-color-scheme="light"]`;
  light hereda lo no redefinido de dark (modelado igual en el script de contraste).
- **Radios congelados (C1)**: `--radius-sm/md/lg/dossier = 4px` por decisión; `xl/2xl`
  solo espejan el puente Tailwind. No introducir radios nuevos en superficies.
- **Tipo**: Inter (variable, `font-display: swap`, preload en `index.html`) +
  JetBrains Mono Nerd Font (local). Escala `--font-size-xs…2xl` (11–24px);
  suelo de texto de apoyo: 11px.
- **Movimiento**: `--transition-duration: 120ms`, ease-out. Kill-switch global
  `prefers-reduced-motion` en `packages/app/src/index.css` (anula duraciones/iteraciones).
  Prohibido (Papel, no-negociable): motion infinito decorativo — ver AUDIT (scan-line,
  severity-pulse, pulse-glow pendientes de clasificar como señal de estado con pausa).

## Primitives (registro real)

Fuente: `packages/ui/src/components/*.tsx` (headless `@kobalte/core` donde aplica).
Contrato: un componente por trabajo; necesidades nuevas = variante del primitive,
nunca un componente definido en `pages/`.

| PRIM | Primitive | Archivo ui | Notas |
|---|---|---|---|
| PRIM-01 | Button / IconButton | `button.tsx`, `icon-button.tsx` | Usar siempre; prohibidos botones hand-rolled con clases sueltas en páginas/diálogos |
| PRIM-02 | TextField / TextInput / TextArea / Field | `text-field.tsx`, `text-input.tsx`, `textarea.tsx`, `field.tsx` | Label visible asociado (`for`/`id` o `Field`+Kobalte); placeholder ≠ label |
| PRIM-03 | Dialog / Popover / Tooltip / HoverCard / Toast | `dialog.tsx`, `popover.tsx`, `tooltip.tsx`, `hover-card.tsx`, `toast.tsx` | Foco atrapado/retornado lo da Kobalte; no reimplementar |
| PRIM-04 | Tabs / Accordion / Collapsible | `tabs.tsx`, `accordion.tsx`, `collapsible.tsx` | Navegación por flechas del primitive |
| PRIM-05 | Menu / DropdownMenu / ContextMenu / List / Select | `menu.tsx`, `dropdown-menu.tsx`, `context-menu.tsx`, `list.tsx`, `select.tsx` | — |
| PRIM-06 | Checkbox / Radio / RadioGroup / Switch / SegmentedControl | `checkbox.tsx`, `radio*.tsx`, `switch.tsx`, `segmented-control.tsx` | — |
| PRIM-07 | Card / Badge / Tag / Avatar / Progress / Spinner | `card.tsx`, `badge.tsx`, `tag.tsx`, `avatar.tsx`, `progress*.tsx`, `spinner.tsx` | Severidad vía tokens `--severity-*` (`utils/severity.tsx`, excepción documentada `SeverityBadge`) |
| PRIM-08 | Icon / AppIcon / FileIcon / ProviderIcon | `icon.tsx`, `app-icon.tsx`, `file-icon.tsx`, `provider-icon.tsx` | Icono solo ⇒ nombre accesible obligatorio |
| PRIM-09 | SessionTurn / MessagePart / BasicTool / ToolErrorCard / SessionReview | `session-turn.tsx`, `message-part*.tsx`, `basic-tool.tsx`, `tool-error-card.tsx`, `session-review.tsx` | Superficie propia de Argos (timeline) |
| PRIM-10 | ThinkingOrb | `thinking-orb.tsx` (+ `src/thinking-orb.ts`) | Estado "listening" de ConnectionGate; decorativo ⇒ `aria-hidden` |

Stories: `packages/ui/stories/` + `*.stories.tsx` junto a cada primitive.

## Matriz de estados obligatoria por superficie

`loading` · `empty` · `error` (con acción de recuperación) · `disabled` (con motivo) ·
`focus-visible` · `forced-colors` · `prefers-reduced-motion`. Toda página nueva declara
sus cuatro estados (loading/empty/error/success) antes del camino feliz.

## Accesibilidad objetivo

WCAG 2.2 AA. Un solo `h1` por vista, landmarks, skip-link al contenido
(presente desde 2026-12-09 en `Layout` → `#main-content`),
foco visible nunca eliminado sin reemplazo `:focus-visible`, targets ≥44px en acciones
primarias/táctiles (deuda: controles densos de escritorio de 28–36px, ver AUDIT).

## Presupuesto de rendimiento (objetivo, aún no medido en navegador)

LCP ≤ 2.5 s · CLS ≤ 0.1 · TBT ≤ 200 ms en la vista principal. El gate de navegador
(axe/Lighthouse/5 viewports) queda **PENDING**: no había dev server en 2026-12-09 y la
regla del repo prohíbe reiniciar app/servidor. Evidencia actual: `reports/fe-gate.md`
(static, exit 1), `reports/fe-detect-{app,ui}.json`, audits propios de `packages/ui`.

## Deuda conocida (declarada en el propio código)

- C7: tono interactivo verde en dark / azul en light (`--border-weak-selected`,
  `--surface-interactive-hover`) — deuda aceptada en comentarios de `theme.css`.
- `--focus-ring` opaco desde 2026-12-09 (`#10B981` dark / `#047857` light), verificado
  contra `--bg-base/surface/elevated` en `audit-contrast.ts` (4.3–7.4:1, umbral 3:1).
- Tokens legacy OC2 (`--surface-base-hover`, `--icon-*-base`, `--alpha-*`) aún en uso.
- El HTML exportado (`report-exporters.ts`) incrusta valores resueltos porque es un
  documento standalone; alineados a los tokens (dark/light) el 2026-12-09. El gate exime
  líneas de definición de custom properties (`--token: valor`).
