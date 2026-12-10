<script setup lang="ts">
const route = useRoute()
const email = ref('')
const password = ref('')
const error = ref('')

async function entrar() {
  try {
    const q = route.query.next ? `?next=${encodeURIComponent(String(route.query.next))}` : ''
    await $fetch(`/api/auth/login${q}`, { method: 'POST', body: { email: email.value, password: password.value } })
    await navigateTo('/facturas')
  } catch {
    error.value = 'Credenciales inválidas'
  }
}
</script>

<template>
  <form @submit.prevent="entrar">
    <h1>Ingresar</h1>
    <p><input v-model="email" type="email" placeholder="correo"></p>
    <p><input v-model="password" type="password" placeholder="clave"></p>
    <button>Entrar</button>
    <p v-if="error">{{ error }}</p>
  </form>
</template>
