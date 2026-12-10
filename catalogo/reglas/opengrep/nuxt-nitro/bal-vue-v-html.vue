<template>
  <article>
    <!-- ruleid: bal-vue-v-html -->
    <div v-html="glosa.observacion"></div>
    <!-- ruleid: bal-vue-v-html -->
    <p class="x" v-html = "renderMarkdown(comentario)" />
    <!-- ok: bal-vue-v-html -->
    <div v-html="DOMPurify.sanitize(glosa.observacion)"></div>
    <!-- ok: bal-vue-v-html -->
    <div v-html="sanitizeHtml(html)"></div>
    <!-- ok: bal-vue-v-html -->
    <p v-html="$t('ayuda.html')"></p>
    <!-- ok: bal-vue-v-html -->
    <p>{{ glosa.observacion }}</p>
  </article>
</template>
