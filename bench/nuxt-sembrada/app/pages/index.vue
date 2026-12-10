<script setup lang="ts">
const { data } = await useFetch('/api/auth/me', { ignoreResponseError: true })
const config = useRuntimeConfig()
</script>

<template>
  <section>
    <h1>{{ config.public.appName }}</h1>
    <p v-if="data?.usuario">Hola, {{ data.usuario.nombre }}.</p>
    <p v-else><NuxtLink to="/login">Iniciar sesión</NuxtLink></p>
  </section>
</template>
