<template>
  <div class="wrap">
    <header>
      <NuxtLink to="/">Facturín</NuxtLink>
      <nav>
        <NuxtLink to="/facturas">Facturas</NuxtLink>
        <NuxtLink to="/admin/usuarios">Usuarios</NuxtLink>
      </nav>
    </header>
    <NuxtPage />
  </div>
</template>

<style>
body { font-family: system-ui, sans-serif; margin: 0; background: #f6f7f9; color: #1c2430 }
.wrap { max-width: 880px; margin: 0 auto; padding: 24px }
header { display: flex; justify-content: space-between; margin-bottom: 24px }
header a { margin-right: 16px; color: #0b5c8f; text-decoration: none }
table { width: 100%; border-collapse: collapse; background: #fff }
td, th { padding: 8px 10px; border-bottom: 1px solid #e3e6ea; text-align: left }
input, button { padding: 8px 10px; font: inherit }
</style>
