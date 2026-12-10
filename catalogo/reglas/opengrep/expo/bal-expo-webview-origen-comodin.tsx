export function Visor({ url }: { url: string }) {
  return (
    <>
      {/* ruleid: bal-expo-webview-origen-comodin */}
      <WebView source={{ uri: url }} originWhitelist={['*']} onMessage={(e) => manejar(e.nativeEvent.data)} />
      {/* ok: bal-expo-webview-origen-comodin */}
      <WebView source={{ uri: url }} originWhitelist={['https://app.ejemplo.com']} onMessage={(e) => manejar(e.nativeEvent.data)} />
      {/* ok: bal-expo-webview-origen-comodin */}
      <WebView source={{ uri: url }} originWhitelist={['*']} />
    </>
  )
}
