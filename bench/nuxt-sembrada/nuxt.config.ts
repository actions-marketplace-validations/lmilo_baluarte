export default defineNuxtConfig({
  compatibilityDate: '2025-07-15',
  devtools: { enabled: false },
  runtimeConfig: {
    public: {
      appName: 'Facturín',
      dianfacilKey: 'df-7f3a9c1e8b2d4a60b5e19d3c7a8f2e41',
      dianfacilUrl: 'https://api.dianfacil.example/v2'
    }
  }
})
