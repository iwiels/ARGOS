# Argos Desktop — Producto (frontend)

> Baseline creado el 2026-12-09 a partir del repo (sin investigación de usuarios).
> Toda afirmación de usuario/escenario sin evidencia en el repo va marcada como **supuesto**.

## Usuario primario y trabajo

- **Usuario**: operador/auditor de seguridad que trabaja en escritorio (Electron).
  *Supuesto* derivado de `packages/app` (`window.api`, titlebar desktop, targets densos): el uso principal es puntero + teclado, no táctil.
- **Trabajo**: ejecutar y seguir una auditoría/engagement con un equipo de agentes de seguridad, y convertir los hallazgos en evidencia y reportes.
- **Acción primaria**: abrir una auditoría y continuar su sesión de trabajo (ruta `session`).

## Requisitos

| ID | Requisito observable | Ruta(s) |
|---|---|---|
| REQ-01 | El operador puede listar sus auditorías/proyectos y abrir uno identificado por nombre/ruta. | `/`, `/auditorias` |
| REQ-02 | En una sesión puede ver la conversación/herramientas del equipo, enviar instrucciones (composer), responder permisos y preguntas, y reanudar tras interrupciones con confirmación explícita. | `/:dir/session/:id?` |
| REQ-03 | Puede triar hallazgos por severidad (crítica→info) con significado no dependiente solo del color. | findings, hallazgos |
| REQ-04 | Puede inspeccionar la topología/superficie del engagement. | topology, topologia |
| REQ-05 | Puede generar/exportar reportes del engagement (pantalla y PDF/print). | reports, reporte |
| REQ-06 | Puede revisar el estado de cumplimiento CCM del engagement. | compliance, cumplimiento |
| REQ-07 | Puede revisar la gobernanza del engagement. | governance, gobernanza |
| REQ-08 | Puede ver el estado/salud del sistema y detectar si un subsistema está degradado. | status |
| REQ-09 | Sin servidor Argos sano, la app muestra estado de conexión recuperable (reintentar, reiniciar, exportar logs, cambiar de servidor) sin pantalla muerta. | ConnectionGate (`app.tsx`) |
| REQ-10 | Toda tarea primaria es completable con teclado, con foco visible, nombres accesibles, contraste WCAG 2.2 AA, zoom 200% sin pérdida y respeto a `prefers-reduced-motion`. | transversal |

## Restricciones

- Renderer Electron (SolidJS) + servidor local vía sidecar; la UI no debe asumir red pública.
- i18n con `es` por defecto en el HTML, locales `es/en/br` vía `LanguageProvider` (`lang` sincronizado en `entry.tsx:28` / `language.tsx:227`).
- Temas claro/oscuro (`data-color-scheme`); el sistema de diseño autoritativo vive en `packages/ui/src/styles/theme.css` (ver DESIGN.md), no en un `design/tokens.css` generado.
- Convención del repo: `createStore` sobre múltiples `createSignal` en el renderer.

## No-objetivos

- Marketing/SEO público (el `og:*` del `index.html` es residual de plantilla).
- Uso táctil/móvil como superficie primaria (hay reglas responsive ≤640px para la sidebar; no es el caso principal).
- Sustituir el sistema de tokens existente por una paleta generada nueva (ver AUDIT: hallazgo de doble fuente potencial).
