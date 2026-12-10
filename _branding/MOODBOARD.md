# baluarte — referencias

Enlaces comprobados el 2026-12-10 (respondían 200), salvo donde se indica.

## Informes de seguridad bien hechos
- **Trail of Bits, publicaciones públicas** — https://github.com/trailofbits/publications/tree/master/reviews
  Lo que tomamos: resumen ejecutivo de una página antes de cualquier detalle; cada hallazgo con ficha fija (dificultad, tipo, objetivo) y recomendación a corto y a largo plazo. Es el origen de separar «arreglo mínimo» de «mejora propuesta».
- **Cure53** — https://cure53.de/
  Sus informes en PDF identifican cada hallazgo con un ID estable y lo ilustran con el request o el fragmento de código exacto. Tomamos el ID mono visible y la prueba literal, sin capturas decorativas.
- **X41 D-Sec** — https://www.x41-dsec.de/
  Fichas de hallazgo con CVSS y vector a la vista. Tomamos el vector completo junto al puntaje, enlazado a la calculadora.
- **FIRST, especificación de CVSS v4.0** — https://www.first.org/cvss/v4.0/specification-document
  Fuente para justificar el puntaje métrica por métrica en vez de dar un número suelto.
- **OWASP ASVS** — https://owasp.org/www-project-application-security-verification-standard/
  El modelo mental de la matriz: por requisito, cumple o no, con el nivel declarado.

## Dossier técnico y documento impreso
- **RFC 9110 en el formato HTML del RFC Editor** — https://www.rfc-editor.org/rfc/rfc9110.html
  Documento técnico largo que funciona en pantalla y en papel: índice, anclas estables, sin adornos. Tomamos la sobriedad y las anclas por ID.
- **Publicaciones del gobierno del Reino Unido (GOV.UK)** — https://www.gov.uk/government/publications
  Lenguaje llano en el resumen, jerarquía tipográfica clara y tablas sin decoración.
- **Edward Tufte** — https://www.edwardtufte.com/ (el sitio bloquea clientes automáticos; no se pudo comprobar)
  Densidad de datos sin «chartjunk»: barras de cobertura finas con el número al lado, nada de anillos ni velocímetros.

## Tipografía editorial
- **Butterick, *Practical Typography*** — https://practicaltypography.com/
  Medida de 60–75 caracteres, interlínea 1.3–1.5 para pantalla, filetes en lugar de cajas.
- **Source Serif 4** — https://github.com/adobe-fonts/source-serif · https://github.com/google/fonts/tree/main/ofl/sourceserif4
  Serifa de transición pensada para texto en pantalla y en papel, con cifras tabulares y versalitas. Licencia OFL, se puede embeber.

## Imaginario
- **Fortificación abaluartada** — https://en.wikipedia.org/wiki/Bastion_fort
  Las plantas de Vauban: trazo fino, geometría estricta, sin perspectiva. De ahí sale la marca.
- **Rayado en dibujo técnico** — https://en.wikipedia.org/wiki/Hatching
  En los planos, el rayado indica corte o zona sin levantar. Lo usamos para «no verificado»: se lee igual en blanco y negro.

## Anti-referencias
- Paneles de «ciberseguridad» oscuros con verde neón, mapas de ataques en vivo y escudos con candado.
- Tarjetas con sombra y degradados morados; puntajes en anillos de progreso; semáforos que solo funcionan con color.
- Informes que dicen «no se encontraron vulnerabilidades» sin decir qué no se revisó.
