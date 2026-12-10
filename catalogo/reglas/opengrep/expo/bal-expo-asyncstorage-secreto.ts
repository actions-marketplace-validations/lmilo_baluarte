// ruleid: bal-expo-asyncstorage-secreto
await AsyncStorage.setItem('refresh_token', tokens.refresh)
// ok: bal-expo-asyncstorage-secreto
await AsyncStorage.setItem('ultimaPantalla', 'inicio')
// ok: bal-expo-asyncstorage-secreto
await SecureStore.setItemAsync('refresh_token', tokens.refresh)
