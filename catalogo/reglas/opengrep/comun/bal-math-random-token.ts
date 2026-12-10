// ruleid: bal-math-random-token
const resetToken = Math.random().toString(36).slice(2)
// ruleid: bal-math-random-token
const invitacion = { codigoVerificacion: Math.floor(Math.random() * 1e6) }
function generarOtp() {
  // ruleid: bal-math-random-token
  return String(Math.floor(Math.random() * 1000000)).padStart(6, '0')
}
// ok: bal-math-random-token
const jitter = Math.random() * 100
// ok: bal-math-random-token
const color = colores[Math.floor(Math.random() * colores.length)]
// ok: bal-math-random-token
const token = crypto.randomUUID()
