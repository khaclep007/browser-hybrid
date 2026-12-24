# PryxBrowser (Android Hybrid Kotlin + Rust + WebAnalyzer-Pryx v12.2)

Proyek browser Android hibrid yang menggabungkan:
- **Kotlin + Android WebView** sebagai shell browser ringan.
- **Rust (`rust-core` / `pryx_core.so`)** melalui JNI untuk memindai API keys, tokens, dan endpoints menggunakan regex engine berkecepatan tinggi.
- **WebAnalyzer-Pryx** yang disuntikkan otomatis ke setiap halaman web via `assets/webanalyzer_pryx.js` dan terhubung ke `window.PryxNative`.

## Cara Build APK via GitHub Actions (Cloud Build)
1. Ekstrak ZIP ini, lalu upload / push ke repository GitHub baru.
2. Buka tab **Actions** -> pilih workflow **Build PryxBrowser (Kotlin + Rust JNI)** -> klik **Run workflow**.
3. Setelah selesai, unduh APK di bagian **Artifacts -> PryxBrowser-Debug-APK**.
