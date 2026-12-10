# baluarte — marca

## Qué es
baluarte es un asesor de seguridad open source (Apache-2.0) que audita **solo proyectos propios**: corre escáneres deterministas, deja que un agente profundice donde ellos no llegan y descarta falsos positivos con una ronda de verificación adversarial. Entrega un reporte con cobertura declarada por control: cumple, falla, no aplica o **no verificado**.

El nombre viene de la fortificación abaluartada: el baluarte es la pieza que sobresale del muro para que ningún tramo quede sin vigilar. Esa es la promesa del producto, que ningún control quede sin declarar. No promete invulnerabilidad.

## Para quién escribe
Para el dueño técnico del proyecto: alguien que sabe leer un diff, un vector CVSS y un `curl`, y que tiene poco tiempo. Primero le dice qué arreglar y después le da el detalle para hacerlo.

## Voz
- **Sobria.** Afirma lo que se comprobó y nada más. Sin adjetivos de alarma («¡crítico!», «catastrófico») ni de consuelo («todo en orden»).
- **Precisa.** Cifras, rutas, vectores y comandos exactos. Si algo es una estimación, lo dice.
- **Sin tranquilidad falsa.** «No verificado» nunca se presenta como «seguro». Lo que no se revisó se muestra igual de visible que lo que falla.
- **Sin alarmismo.** La severidad la pone el CVSS justificado métrica por métrica, no el tono.
- **Tutea** en español (`tú`); en inglés, voz directa y en segunda persona.

| Sí | No |
|---|---|
| «12 controles no se verificaron: falta acceso a la cuenta de Cloudflare.» | «Revisamos tu infraestructura.» |
| «Cualquier usuario autenticado lee facturas de otro cliente cambiando el id.» | «Grave vulnerabilidad de seguridad detectada.» |
| «Sospecha: no se pudo reproducir en local.» | «Posible problema.» |

## Logotipo
- **Marca:** `logo.svg`. Planta de un baluarte vista desde arriba: dos caras que se juntan en el ángulo saliente (~66°), dos flancos cortos y la cortina que lo une al muro; los extremos de la cortina suben porque ahí empiezan los flancos de los baluartes vecinos. La línea interior calada es el parapeto. Lo que la separa de una casa o de un arco es la cortina que sigue a lado y lado y se dobla hacia arriba.
- **Construcción:** retícula de 48 × 48; cortina de 3 u de grosor en y = 39.5, con los extremos levantados hasta y = 31; baluarte de x = 11 a 37 con el saliente en (24, 10); parapeto calado de 2 u, a 4 u de las caras.
- **Logotipo completo:** marca + «baluarte» en minúscula, Source Serif 4 semibold, altura de la x alineada con los flancos. Separación entre marca y palabra: el ancho de un flanco (4 u a escala).
- **Color:** tinta `#1C1B18` sobre papel `#FAF8F3`, o papel sobre tinta. Nunca en color de severidad ni con degradados.
- **Tamaño mínimo:** 16 px de alto (el parapeto se pierde por debajo; en 12 px se usa la silueta sin calado).
- **Área de respeto:** media altura de la marca a cada lado.

## Lo que la marca no hace
- Sin emojis ni candados, escudos o calaveras de banco de imágenes.
- Sin degradados, brillos, «modo hacker» verde sobre negro ni estética de terminal como disfraz.
- El color se reserva para severidad y estado de control (ver `TOKENS.md`).
