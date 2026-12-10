export default defineNuxtConfig({
  runtimeConfig: {
    sessionPassword: '',
    stripeSecretKey: '',
    public: {
      apiBase: '/api',
      // ok: bal-nuxt-public-config-secreto
      supabaseAnonKey: '',
      // ok: bal-nuxt-public-config-secreto
      stripePublishableKey: '',
      // ruleid: bal-nuxt-public-config-secreto
      stripeSecretKey: '',
      // ruleid: bal-nuxt-public-config-secreto
      githubToken: '',
      // ruleid: bal-nuxt-public-config-secreto
      supabaseServiceRoleKey: '',
    },
  },
})
