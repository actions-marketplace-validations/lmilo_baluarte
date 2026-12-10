<script setup lang="ts">
const route = useRoute()
const { data: f } = await useFetch<any>(`/api/facturas/${route.params.id}`)
const textoLegal = '<small>Documento generado por <b>Facturín</b>. Conserve este comprobante.</small>'
</script>

<template>
  <section v-if="f">
    <h1>Factura {{ f.numero }}</h1>
    <p>Estado: {{ f.estado }} · Total: {{ f.total }}</p>
    <table>
      <tr><th>Concepto</th><th>Cant.</th><th>Precio</th></tr>
      <tr v-for="i in f.items" :key="i.id">
        <td>{{ i.descripcion }}</td><td>{{ i.cantidad }}</td><td>{{ i.precioUnitario }}</td>
      </tr>
    </table>
    <h3>Notas</h3>
    <div v-html="f.notas" />
    <p v-html="textoLegal" />
  </section>
</template>
