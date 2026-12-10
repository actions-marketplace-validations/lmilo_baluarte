// ruleid: bal-postmessage-sin-origen
window.addEventListener('message', (e) => {
  aplicarConfig(e.data)
})

// ok: bal-postmessage-sin-origen
window.addEventListener('message', (e) => {
  if (e.origin !== 'https://pagos.ejemplo.com') return
  aplicarConfig(e.data)
})

// ruleid: bal-postmessage-sin-origen
iframe.contentWindow.postMessage({ token: sesion.token }, '*')
// ok: bal-postmessage-sin-origen
iframe.contentWindow.postMessage({ tema: 'oscuro' }, '*')
