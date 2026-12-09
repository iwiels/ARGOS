# Argos Desktop — Trazabilidad REQ → pantalla → primitives → gate

Creado 2026-12-09 desde el código real (baseline de auditoría, ver AUDIT-2026-12-09.md) y
actualizado tras las correcciones de la misma fecha. El gate **estático es PASS** (exit 0,
0 FAIL en app y ui; WARN waiveados en `fe.waivers.json`). El gate de **navegador sigue
PENDING** (sin dev server; la regla del repo prohíbe reiniciar app/servidor), por lo que
ninguna fila se declara PASS completa ni se da por cerrada la tarea.

Gate de referencia: `reports/fe-gate.json` (app: WARN, 0 fail / 110 warn / 52 info, 94 waived),
`reports/fe-detect-{app,ui}.json` (0 fail en ambos), `reports-ui/fe-gate.json` (ui: 0 fail, 16 waived).
Checks propios del repo: `audit-contrast` ✅ (con pares de foco) · `audit-tokens` ✅ ·
tests ✅ (app 693, ui 28 + DOM 19) · `tsgo` ✅ en ambos.

| REQ | Pantalla | Primitives | Gate (static) | Gate (browser/axe/CWV) | Bloqueo principal |
|---|---|---|---|---|---|
| REQ-01 Lista de auditorías | `pages/home.tsx`, `components/audit/audit-list-view.tsx` | PRIM-07/10, skeleton `role=status` | PASS (static) | PENDING | h1 sr-only añadido a la vista prompt |
| REQ-02 Sesión | `pages/session.tsx`, `pages/session/**`, `components/prompt-input*` | PRIM-01/02/03/09/10 | PASS (static) | PENDING | foco restaurado, `text-accent-fg`, question-dock con toggles |
| REQ-03 Hallazgos | `pages/findings.tsx`, `components/session/finding/cockpit/**` | PRIM-01/05/07 (parcial: cards hand-rolled) | PASS (static) | PENDING | P0-1 corregido (botón stretched + aria-current); severidad en texto SR |
| REQ-04 Topología | `pages/topology.tsx`, `components/session/topology-canvas.tsx` | PRIM-01/08 (canvas sin alternativa texto completa) | PASS (static) | PENDING | `<A>` desanidado; dot sólido + conteo SR (canvas >500: P2 abierto) |
| REQ-05 Reportes | `pages/reports.tsx`, `utils/report-exporters.ts` | PRIM-01/05 (7 `<select>` nativos saltan PRIM-05) | PASS (static) | PENDING | doble `<h1>` corregido; paleta exporte alineada (P2: 8 acciones) |
| REQ-06 Cumplimiento CCM | `pages/ccm.tsx` | PRIM-07 | PASS (static) | PENDING | loading sin empty-state fantasma |
| REQ-07 Gobernanza | `pages/governance.tsx` | PRIM-05 omitido (select nativo) | PASS (static) | PENDING | loading sin empty-state fantasma |
| REQ-08 Estado | `pages/status.tsx` | PRIM-07 (ops-shell hand-rolled) | PASS (static) | PENDING | dots sólidos `*-fg-*`; títulos de sección `<h2>` |
| REQ-09 Conexión/error | `app.tsx` ConnectionGate/ErrorPage, `pages/error.tsx` | PRIM-10 | PASS (static) | PENDING | loading con texto SR (`role=status`) |
| REQ-10 A11y transversal | todas | todas | PASS (static) | PENDING | foco + ring opaco + skip-link + targets ≥24px (44px en primarias: deuda) |

## Disputas del detector (no waivers: corregir el parser o el código)

- Falsos positivos confirmados: `field-label` con `aria-label` presente
  (`governance.tsx:348`, `reports.tsx:638`); `nested-interactive` en hermanos
  (`session.tsx:1424,1446,1457`); `duplicate-id` sobre expresiones Solid (`providerID()`);
  `dangerous-html` sobre `innerHTML=""` de limpieza y tests; `hydration-*` (app CSR Electron);
  `copy-buzzword` sobre la clase `bg-bg-elevated`.
- Nunca waivear: `topology.tsx:220` y los docks (P1-5), `field-label` reales (P1-9), `tiny-text` (`topology-canvas.css:240`).

## Registro de cambios

- 2026-12-09 — Baseline de auditoría (PRODUCT/DESIGN/TRACEABILITY + AUDIT-2026-12-09.md).
  Evidencia: `reports/fe-gate.{json,md}`, `reports/fe-detect-{app,ui}.json`, `reports-ui/fe-gate.{json,md}`.
  Auditor independiente (papel-auditor): veredicto HOLD, 1×P0 + 13×P1 (ver AUDIT).
  Recon cuantitativo (explore): 76 primitives/61 stories en ui, `<Card>` con 0 usos en app,
  103 `<button>` raw vs 93 `<Button>`, conteos de valores raw/estados/i18n en AUDIT §P2-P3.
  Sin cambios de código UI en esta pasada (informe solamente, decisión conservadora registrada).
- 2026-12-09 — Correcciones P0/P1 (+ P2/P3 baratos): teclado en findings, foco/ring,
  skip-link, desanidamientos, labels, toggles, targets, loading, headings, motion JS,
  CSS muerto, paleta de exporte, Select nombra el trigger (test DOM nuevo), waivers (9).
  Engine Papel: scanner brace-aware + strip de comentarios + skips de genéricos/ids
  dinámicos/spreads, exclusión de `*.stories.*`, exenciones de regla (57/57 tests, +8 regresiones).
  Gate estático exit 0 en app y ui (0 FAIL). Re-auditoría independiente: 13/14 verificados y,
  tras el fix de forwarding del Select, P1-9 VERIFIED — veredicto final PASS con
  browser/axe/CWV PENDING (sin bloqueantes P0/P1 restantes).
  Browser/axe/CWV: PENDING. Deuda WARN aceptada y registrada: `typescript-any` (barrido de
  tipos), remanentes `tw-arbitrary-*` (valores one-off), targets densos 28–36px de escritorio
  (<44px en no-primarias), titles informativos hover-only (P2).
