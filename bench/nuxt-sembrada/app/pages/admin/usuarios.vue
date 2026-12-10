<script setup lang="ts">
const { data: yo } = await useFetch<any>('/api/auth/me', { ignoreResponseError: true })
if (import.meta.client && yo.value?.usuario?.rol !== 'admin') {
  await navigateTo('/')
}
const { data: usuarios } = await useFetch<any[]>('/api/admin/usuarios')
</script>

<template>
  <section>
    <h1>Usuarios de la clínica</h1>
    <table>
      <tr><th>Correo</th><th>Nombre</th><th>Rol</th></tr>
      <tr v-for="u in usuarios" :key="u.id"><td>{{ u.email }}</td><td>{{ u.nombre }}</td><td>{{ u.rol }}</td></tr>
    </table>
    <a href="/api/admin/usuarios/exportar">Exportar CSV</a>
  </section>
</template>
