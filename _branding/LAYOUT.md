# baluarte — retícula y componentes del reporte

El reporte es un documento, no un panel: se lee de arriba abajo y se imprime entero. La interacción (filtros, abrir y cerrar) solo ayuda a recorrerlo; sin JavaScript todo sigue siendo legible.

## Jerarquía (orden fijo)
1. **Cabecera del documento:** marca, aviso de reporte privado, nombre del proyecto y una línea de metadatos en mono (corrida, modo, catálogo, **fecha de corte**, versión). La fecha de corte se marca si falta o si tiene más de 7 días.
2. **Qué arreglar primero:** escala de exposición (4 tramos, el actual relleno), resumen ejecutivo corto, lista «Arregla primero» (hasta 5 confirmados, con severidad, ubicación, CVSS y esfuerzo, enlazados al detalle) y barra de cobertura con el total de no verificados a la vista.
3. **Hallazgos:** barra de filtros y un bloque por hallazgo.
4. **Matriz de cobertura por estándar** y **cobertura por control**.
5. **Lo no verificado y por qué:** sección con rayado diagonal en el filete superior y fondo tenue. Va completa, sin plegar.
6. Lo que está bien · Descartados · Herramientas · pie.

## Retícula
- **≥ 1100 px:** dos columnas, `220px | minmax(0, 1fr)`, separación 64 px, ancho máximo 1280 px. La izquierda es el índice fijo (`position: sticky`) con conteos; la derecha es el documento (prosa a 68 ch máx., tablas y diffs a todo el ancho de la columna).
- **760–1099 px:** una columna; el índice pasa a una lista horizontal bajo la cabecera.
- **< 760 px:** una columna con márgenes de 20 px; las tablas de control y de herramientas se apilan (cada fila es un bloque con su etiqueta), los bloques de código hacen scroll horizontal propio y nunca el documento.
- **Impresión (A4):** una columna, márgenes 16 mm, todo desplegado, sin índice, filtros ni botones; encabezado de página con proyecto y número de página; cada hallazgo empieza sin partir su cabecera.

## Componentes
- **Etiqueta de severidad:** icono de escalera de 4 peldaños + nombre, en el color de la severidad sobre su tinte al 10 %. Radio 2 px.
- **Marca de estado de hallazgo:** «Confirmado» con borde continuo; «Sospecha · no reproducido» con borde discontinuo. Sin color: el estado no es severidad.
- **Marca de resultado de control:** icono (visto, aspa, «?» discontinuo, guion) + texto, en el color del resultado.
- **Escala de exposición:** 4 tramos iguales con su nombre debajo; el actual relleno en el color de severidad equivalente y en negrita, los demás con filete.
- **Barra de cobertura:** segmentos proporcionales cumple / falla / no verificado (rayado) con separación de 2 px y leyenda numérica debajo. No aplica se informa aparte, fuera del total.
- **Hallazgo:** `<details>` con resumen en dos líneas (número, severidad, título, estado, CVSS; luego ubicación y controles en mono). Cuerpo en dos columnas a partir de 900 px: ficha técnica a la izquierda (`dl`: CVSS con vector enlazado a la calculadora de FIRST, controles, CWE, ubicación, origen, avisos, esfuerzo) y relato a la derecha (daño, evidencia, reproducción, por qué es sospecha, arreglo mínimo con parche, mejora). La justificación CVSS va en tabla métrica → razón.
- **Bloque de código:** fondo `paper-2`, mono 13 px, scroll horizontal propio, etiqueta del tipo (comando, request, test, sql) encima.
- **Diff:** una línea por fila; `+` y `-` conservan su signo (legible sin color) y llevan fondo tenue verde o rojo; `@@` en tinta clara.
- **Barra de filtros:** grupos de botones conmutables (`aria-pressed`) para severidad y estado con su conteo, `select` de control, «Restablecer», «Abrir todos / Cerrar todos» y una región viva con «Mostrando n de t». Estado vacío con acción para restablecer.
- **Tablas:** cabecera en `paper-2`, filetes horizontales de 1 px, cifras tabulares alineadas a la derecha, sin rayado cebra.

## Accesibilidad
Enlace «Saltar al contenido», un solo `h1`, secciones con `aria-labelledby`, foco visible de 2 px en tinta, objetivos táctiles ≥ 24 × 24 px (44 en móvil), `prefers-reduced-motion` respetado, y ningún dato transmitido solo por color.
