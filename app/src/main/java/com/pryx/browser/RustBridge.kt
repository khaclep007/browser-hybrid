package com.pryx.browser

object RustBridge {
    init {
        System.loadLibrary("pryx_core")
    }

    /**
     * Memindai konten teks (HTML/JS/CSS) menggunakan Rust regex engine super cepat
     * untuk mendeteksi API keys, token, dan secrets.
     * Mengembalikan JSON array dari temuan.
     */
    external fun scanTextForSecrets(text: String, sourceUrl: String): String

    /**
     * Memindai pola endpoint API/GraphQL/Internal URL dari aset JS/HTML.
     * Mengembalikan JSON array dari endpoint unik.
     */
    external fun scanEndpoints(text: String, baseOrigin: String): String

    /**
     * Memeriksa versi Rust engine.
     */
    external fun getEngineVersion(): String
}
