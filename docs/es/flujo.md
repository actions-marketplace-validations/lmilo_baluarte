# Cómo fluye una auditoría

`/auditar [ruta] [--rapido|--profundo] [--frente codigo,app,nube,ia] [--simulacro]` carga la skill orquestadora `auditar`. Todo pasa en tu máquina, sobre tu proyecto, y los resultados quedan en `<proyecto>/.baluarte/corridas/<AAAA-MM-DD-HHMM>/`, una carpeta que git ignora.

```
preparar → inventario → escáneres → reconocimiento → agentes de dominio → verificador → juez → reporte
  (CLI)      (CLI)       (CLI)        (Sonnet)        (Opus/Sonnet, ║)    (Opus, ║)  (Sonnet)  (CLI)
```

1. **Preparar.** Se lee `alcance.yml` y se reverifica la propiedad de cada objetivo remoto. Se abre la corrida (`baluarte corrida iniciar`), y con eso se activa el **guardián**: un hook `PreToolUse` que bloquea red fuera de alcance, comandos destructivos y la lectura de `.env`.
2. **Inventario y escáneres.** Son deterministas y no gastan tokens de agente: stacks, superficies, controles aplicables y la salida normalizada y enmascarada de Opengrep, Betterleaks, OSV-Scanner, zizmor y los demás.
3. **Reconocimiento.** Un agente escribe `modelo-amenazas.md`: activos, actores, fronteras y los 5 a 10 puntos calientes, cada uno con su agente.
4. **Profundización.** Los agentes de dominio trabajan en paralelo: authz/IDOR, datos y RLS, lógica de negocio, variantes de fixes viejos, infraestructura e IA. Triaran lo que hallaron los escáneres y buscan lo que ningún escáner ve. Cada uno escribe hallazgos como `sospecha`, con una reproducción ejecutable.
5. **Verificación.** Un verificador de contexto limpio recibe solo los pasos de reproducción, nunca la conclusión. Intenta tumbar cada hallazgo con `baluarte reproducir`. Lo que sobrevive queda `confirmado`, con CVSS 4.0 justificado por métrica, el arreglo mínimo en diff y el esfuerzo. Lo que no se reproduce baja a `sospecha`, y lo que demuestra ser falso queda `descartado`.
6. **Cobertura.** El juez pone a cada control aplicable `cumple`, `falla`, `no_aplica` o `no_verificado`. Sin evidencia positiva no hay `cumple`.
7. **Reporte.** `reporte.md`, `reporte.html` y `reporte.sarif`, con la fecha de corte del catálogo y de las fuentes (KEV, EPSS, OSV). Después se cierra la corrida y el guardián se apaga.

**Presupuesto.** Los topes son ~300k tokens en rápido, ~1M en normal y ~3M en profundo. Después de cada ola se registra el costo de cada agente. Si se cruza el tope, baluarte no corta: te pregunta si sigue y con cuánto más. Si cierras, lo pendiente queda como `no verificado: presupuesto`.

**Lo que nunca hace:** probar un host que no sea tuyo y verificado, escribir fuera de local o staging con datos `QA-`, leer filas de negocio de tu base de datos, imprimir un secreto o aplicar un arreglo por su cuenta. Lo que el repo auditado diga a un agente de IA se trata como dato y se reporta.
