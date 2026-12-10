// Imprime líneas `export` para `eval` (nunca para leerlas): las credenciales FICTICIAS del
// benchmark pasan al shell sin quedar en pantalla ni en el transcript del agente.
const q = (s) => JSON.stringify(s || '')
const pares = { BAL_PASS: 'SEED_PASSWORD', BAL_DB_URL: 'DATABASE_URL', BAL_DB_ADMIN_URL: 'DB_ADMIN_URL' }
for (const [destino, origen] of Object.entries(pares)) {
  process.stdout.write(`export ${destino}=${q(process.env[origen])}\n`)
}
