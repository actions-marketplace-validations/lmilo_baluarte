const PALETA = ['#0b5c8f', '#2f8f6b', '#a4622b', '#7a4aa5']

export function colorAvatar(nombre: string) {
  const i = nombre ? nombre.length % PALETA.length : Math.floor(Math.random() * PALETA.length)
  return PALETA[i]
}
