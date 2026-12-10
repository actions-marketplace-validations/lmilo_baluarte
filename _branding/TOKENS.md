# baluarte — tokens

Fuente de verdad del reporte HTML (`src/baluarte/reporte/plantilla.html.j2`, bloque `:root`). Si cambias un valor aquí, cámbialo allí y vuelve a medir el contraste (`python` con la fórmula de luminancia relativa de WCAG 2.2; no a ojo).

## Color base

| Token | Hex | Uso | Contraste sobre `paper` |
|---|---|---|---|
| `--paper` | `#FAF8F3` | fondo, papel cálido | — |
| `--paper-2` | `#F2EFE7` | bloques de código, filas de cabecera | — |
| `--ink` | `#1C1B18` | texto, marca, foco | 16.23 : 1 |
| `--ink-2` | `#55514A` | texto secundario, etiquetas | 7.43 : 1 |
| `--ink-3` | `#66625A` | notas al pie, metadatos | 5.72 : 1 |
| `--rule` | `#D8D3C7` | filetes de 1 px (decorativos, no llevan información) | 1.41 : 1 |

El foco visible es un contorno de 2 px en `--ink` con 2 px de separación (16 : 1). No hay color de acento: los controles se distinguen por forma y peso.

## Severidad
Color + icono de escalera (4 peldaños, ordinal) + texto. El color nunca va solo.

| Severidad | Token | Hex | Peldaños | sobre `paper` | sobre `paper-2` | sobre su tinte 10 % |
|---|---|---|---|---|---|---|
| Crítica | `--sev-critica` | `#A01B1B` | ■■■■ | 7.42 | 6.85 | 6.25 |
| Alta | `--sev-alta` | `#A8430C` | ■■■□ | 5.70 | 5.26 | 4.93 |
| Media | `--sev-media` | `#80600A` | ■■□□ | 5.50 | 5.08 | 4.82 |
| Baja | `--sev-baja` | `#2A5B8A` | ■□□□ | 6.68 | 6.17 | 5.76 |
| Info | `--sev-info` | `#5C5850` | □□□□ (punteado) | 6.67 | 6.16 | 5.78 |

Todos pasan AA para texto normal (≥ 4.5 : 1) incluso sobre el tinte de la etiqueta, y ≥ 3 : 1 como elemento gráfico.

## Resultado de control

| Resultado | Token | Hex | Icono (sin color se distingue por forma) | sobre `paper` | sobre tinte |
|---|---|---|---|---|---|
| Cumple | `--res-cumple` | `#2B6A3C` | círculo lleno con visto | 6.13 | 5.32 |
| Falla | `--res-falla` | `#A01B1B` | cuadrado lleno con aspa | 7.42 | 6.25 |
| No verificado | `--res-nv` | `#7E2F78` | círculo discontinuo con «?», relleno rayado en barras | 7.71 | 6.58 |
| No aplica | `--res-na` | `#66625A` | círculo vacío con guion | 5.72 | 5.00 |

«No verificado» lleva además un **rayado diagonal** (convención de plano: zona no levantada) en barras y en la sección que lo lista. Así se ve también impreso en blanco y negro.

## Diff
| Línea | Fondo | Marca | Texto |
|---|---|---|---|
| `+` | `#DADFD2` (verde 12 % sobre `paper-2`) | `+` en `#2B6A3C` (4.79 : 1) | `--ink` (12.68 : 1) |
| `-` | `#E8D6CF` (rojo 12 % sobre `paper-2`) | `-` en `#A01B1B` (5.61 : 1) | `--ink` (12.26 : 1) |
| `@@` | sin fondo | — | `--ink-3` |

## Tipografía
- **Texto y títulos:** Source Serif 4 (OFL 1.1), subconjunto latino, eje de peso 400–700, tamaño óptico fijado en 20. Embebida en base64 (40 KB woff2). `font-synthesis: none`: no hay cursivas.
- **Datos y código:** `ui-monospace, "SF Mono", "JetBrains Mono", "Cascadia Mono", Menlo, Consolas, "Liberation Mono", monospace`. Solo para IDs, rutas, vectores, comandos y diffs; nunca como disfraz «técnico».
- Cifras: `font-variant-numeric: tabular-nums lining-nums` en tablas y puntajes.

Escala (razón ~1.25, rem fijos, sin tipografía fluida):

| Paso | Tamaño | Interlínea | Uso |
|---|---|---|---|
| `--fs-xs` | 0.8125rem (13 px) | 1.45 | mono en tablas, pies |
| `--fs-sm` | 0.90625rem (14.5 px) | 1.5 | etiquetas, metadatos |
| `--fs-base` | 1.0625rem (17 px) | 1.55 | texto |
| `--fs-md` | 1.3125rem (21 px) | 1.3 | título de hallazgo |
| `--fs-lg` | 1.75rem (28 px) | 1.2 | título de sección |
| `--fs-xl` | 2.75rem (44 px) | 1.05 | nombre del proyecto (32 px en móvil) |

Medida del texto corrido: máx. 68 ch.

## Espaciado
Base 4 px: `--s1` 4 · `--s2` 8 · `--s3` 12 · `--s4` 16 · `--s5` 24 · `--s6` 32 · `--s7` 48 · `--s8` 72. Más aire encima de un título que debajo (s7 arriba, s4 abajo en secciones).

## Forma
- Radios: 2 px en etiquetas y botones; 0 en tablas y bloques. Sin sombras: la profundidad la dan los filetes.
- Filetes: 1 px `--rule`; 2 px `--ink` solo bajo la cabecera del documento y sobre cada sección principal.

## Movimiento
150 ms `cubic-bezier(.2,.7,.2,1)` en hover/foco y al abrir un hallazgo. Con `prefers-reduced-motion: reduce`, nada se anima.
