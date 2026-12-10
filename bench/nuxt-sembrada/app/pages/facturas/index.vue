<script setup lang="ts">
const { data: facturas } = await useFetch<any[]>('/api/facturas')
const q = ref('')
const { data: pacientes, refresh } = await useFetch<any[]>('/api/pacientes/buscar', { query: { q } })
</script>

<template>
  <section>
    <h1>Facturas</h1>
    <table>
      <tr><th>Número</th><th>Estado</th><th>Total</th></tr>
      <tr v-for="f in facturas" :key="f.id">
        <td><NuxtLink :to="`/facturas/${f.id}`">{{ f.numero }}</NuxtLink></td>
        <td>{{ f.estado }}</td>
        <td>{{ f.total }}</td>
      </tr>
    </table>
    <h2>Pacientes</h2>
    <input v-model="q" placeholder="buscar" @input="refresh()">
    <ul>
      <li v-for="p in pacientes" :key="p.id">
        <span class="av" :style="{ background: colorAvatar(p.nombre) }" />
        <span v-html="resaltar(p.nombre, q)" />
      </li>
    </ul>
  </section>
</template>
