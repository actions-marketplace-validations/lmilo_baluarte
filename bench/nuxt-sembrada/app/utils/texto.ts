export function escapar(s: string) {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
}

export function resaltar(texto: string, q: string) {
  const seguro = escapar(texto)
  if (!q) return seguro
  return seguro.split(escapar(q)).join(`<mark>${escapar(q)}</mark>`)
}
