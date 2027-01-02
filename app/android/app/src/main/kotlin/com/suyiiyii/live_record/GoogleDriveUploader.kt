package com.suyiiyii.live_record

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URI
import java.net.URL
import java.net.URLEncoder
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

class DriveAuthException(val code: Int, message: String) : Exception(message)

/** Direct Google Drive v3 resumable uploader using OAuth2 refresh_token credentials. */
class GoogleDriveUploader {
    data class DriveConfig(
        val clientId: String, val clientSecret: String, val refreshToken: String,
        val folder: String, val device: String, val tokenUri: String,
    ) {
        val cacheKey: String get() = "$clientId|${refreshToken.take(12)}|$folder"
    }

    private val tokenLock = Any()
    private var cachedAccessToken: String? = null
    private var cachedTokenKey: String? = null
    private var tokenExpiresAtMs = 0L
    private val folderCache = ConcurrentHashMap<String, String>()

    companion object {
        private const val DEFAULT_FOLDER = "personal/alldayrec/inbox"
        private const val DEFAULT_TOKEN_URI = "https://oauth2.googleapis.com/token"
        private const val FOLDER_MIME = "application/vnd.google-apps.folder"
        const val DEFAULT_BITRATE_BPS = 24_000
        const val MIN_BITRATE_BPS = 12_000
        const val MAX_BITRATE_BPS = 64_000

        private fun normalizeBitrateBps(raw: Int): Int? {
            if (raw <= 0) return null
            val bps = if (raw <= 128) raw * 1000 else raw
            return bps.coerceIn(MIN_BITRATE_BPS, MAX_BITRATE_BPS)
        }

        /** Resolve target Opus bitrate (bps) from Drive JSON token (`bitrate` / `bitrate_bps`) or server URL
         *  query parameter (`?bitrate=...`), clamping to 12–64 kbps and defaulting to 24 kbps. */
        fun resolveBitrateBps(server: String?, token: String?): Int {
            if (!token.isNullOrBlank()) {
                runCatching { decodeJsonToken(token) }.getOrNull()?.let { obj ->
                    val fromJson = obj.optInt("bitrate_bps", 0).takeIf { it > 0 }
                        ?: obj.optInt("bitrate", 0).takeIf { it > 0 }
                    if (fromJson != null) normalizeBitrateBps(fromJson)?.let { return it }
                }
            }
            if (!server.isNullOrBlank()) {
                val query = runCatching { URI(server).rawQuery }.getOrNull().orEmpty()
                for (pair in query.split('&')) {
                    val eq = pair.indexOf('=')
                    if (eq <= 0) continue
                    val k = pair.substring(0, eq).lowercase()
                    if (k == "bitrate" || k == "bitrate_bps") {
                        pair.substring(eq + 1).toIntOrNull()?.let { raw ->
                            normalizeBitrateBps(raw)?.let { return it }
                        }
                    }
                }
            }
            return DEFAULT_BITRATE_BPS
        }

        fun isGoogleDriveServer(server: String?): Boolean {
            if (server.isNullOrBlank()) return false
            val host = runCatching { URI(server).host?.lowercase() }.getOrNull() ?: return false
            return host == "www.googleapis.com" || host == "drive.google.com" || host == "googleapis.com"
        }

        private fun sanitizeDevice(raw: String): String =
            raw.trim().replace(Regex("[^A-Za-z0-9._-]+"), "_").trim('_').ifEmpty { "phone" }

        private fun decodeJsonToken(token: String): JSONObject {
            val trimmed = token.trim()
            if (trimmed.startsWith("{")) return JSONObject(trimmed)
            val decoded = try {
                String(Base64.getUrlDecoder().decode(trimmed), Charsets.UTF_8)
            } catch (_: Exception) {
                String(Base64.getDecoder().decode(trimmed), Charsets.UTF_8)
            }
            return JSONObject(decoded.trim())
        }

        fun resolveDeviceName(token: String, fallbackDevice: String): String {
            val dev = runCatching { decodeJsonToken(token).optString("device", "") }.getOrNull()
            return sanitizeDevice(if (dev.isNullOrBlank()) fallbackDevice else dev)
        }

        fun parseConfig(server: String, token: String, fallbackDevice: String): DriveConfig {
            val obj = try { decodeJsonToken(token) } catch (e: Exception) {
                throw DriveAuthException(401, "Invalid Google Drive JSON/Base64 token: ${e.message}")
            }
            val clientId = obj.optString("client_id", "").trim()
            val clientSecret = obj.optString("client_secret", "").trim()
            var refreshToken = obj.optString("refresh_token", "").trim()
            if (refreshToken.isEmpty() && obj.has("token")) {
                val nested = obj.opt("token")
                refreshToken = when (nested) {
                    is JSONObject -> nested.optString("refresh_token", "").trim()
                    is String -> runCatching { JSONObject(nested).optString("refresh_token", "").trim() }.getOrDefault("")
                    else -> ""
                }
            }
            if (clientId.isEmpty() || clientSecret.isEmpty() || refreshToken.isEmpty()) {
                throw DriveAuthException(401, "Token missing client_id, client_secret, or refresh_token")
            }
            val uriPath = runCatching { URI(server).path?.trim('/') }.getOrNull().orEmpty()
            val folder = obj.optString("folder", "").trim().trim('/').ifEmpty { uriPath.ifEmpty { DEFAULT_FOLDER } }
            val device = sanitizeDevice(obj.optString("device", "").ifBlank { fallbackDevice })
            val tokenUri = obj.optString("token_uri", "").trim().ifEmpty { DEFAULT_TOKEN_URI }
            return DriveConfig(clientId, clientSecret, refreshToken, folder, device, tokenUri)
        }

        private fun enc(s: String): String = URLEncoder.encode(s, "UTF-8")
    }

    private class RetryUnauthorized : Exception()

    private fun getAccessToken(cfg: DriveConfig, forceRefresh: Boolean = false): String = synchronized(tokenLock) {
        val now = System.currentTimeMillis()
        if (!forceRefresh && cachedAccessToken != null && cachedTokenKey == cfg.cacheKey && now < tokenExpiresAtMs - 60_000L) {
            return cachedAccessToken!!
        }
        val form = "client_id=${enc(cfg.clientId)}&client_secret=${enc(cfg.clientSecret)}&refresh_token=${enc(cfg.refreshToken)}&grant_type=refresh_token"
        val conn = URL(cfg.tokenUri).openConnection() as HttpURLConnection
        conn.requestMethod = "POST"; conn.connectTimeout = 15_000; conn.readTimeout = 30_000; conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded")
        conn.outputStream.use { it.write(form.toByteArray(Charsets.UTF_8)) }
        val code = conn.responseCode
        val body = (if (code < 400) conn.inputStream else conn.errorStream)?.use { String(it.readBytes(), Charsets.UTF_8) }.orEmpty()
        if (code in 400..403) { cachedAccessToken = null; throw DriveAuthException(code, "OAuth HTTP $code: ${body.take(200)}") }
        if (code != 200) throw IOException("OAuth HTTP $code: ${body.take(200)}")
        val json = JSONObject(body)
        val access = json.optString("access_token", "")
        if (access.isEmpty()) throw IOException("OAuth response missing access_token")
        cachedAccessToken = access; cachedTokenKey = cfg.cacheKey
        tokenExpiresAtMs = now + json.optLong("expires_in", 3600L) * 1000L
        return access
    }

    private fun ensureFolderPath(cfg: DriveConfig, accessToken: String, parts: List<String>): String {
        var parentId = "root"
        for (seg in parts.filter { it.isNotBlank() }) {
            val key = "${cfg.cacheKey}/$parentId/$seg"
            folderCache[key]?.let { parentId = it; continue }
            val escaped = seg.replace("\\", "\\\\").replace("'", "\\'")
            val q = "name = '$escaped' and '$parentId' in parents and mimeType = '$FOLDER_MIME' and trashed = false"
            val getConn = URL("https://www.googleapis.com/drive/v3/files?q=${enc(q)}&fields=files(id,name)&spaces=drive&pageSize=1").openConnection() as HttpURLConnection
            getConn.requestMethod = "GET"; getConn.connectTimeout = 15_000; getConn.readTimeout = 30_000
            getConn.setRequestProperty("Authorization", "Bearer $accessToken")
            val getCode = getConn.responseCode
            val getBody = (if (getCode < 400) getConn.inputStream else getConn.errorStream)?.use { String(it.readBytes(), Charsets.UTF_8) }.orEmpty()
            if (getCode == 401) throw RetryUnauthorized()
            if (getCode == 403) throw DriveAuthException(getCode, "Drive list HTTP 403: ${getBody.take(200)}")
            if (getCode != 200) throw IOException("Drive list HTTP $getCode: ${getBody.take(200)}")
            val files = JSONObject(getBody).optJSONArray("files")
            val foundId = if (files != null && files.length() > 0) files.getJSONObject(0).optString("id", "") else ""
            val resolvedId = if (foundId.isNotEmpty()) foundId else {
                val c = URL("https://www.googleapis.com/drive/v3/files?fields=id").openConnection() as HttpURLConnection
                c.requestMethod = "POST"; c.connectTimeout = 15_000; c.readTimeout = 30_000; c.doOutput = true
                c.setRequestProperty("Authorization", "Bearer $accessToken")
                c.setRequestProperty("Content-Type", "application/json; charset=UTF-8")
                c.outputStream.use { it.write(JSONObject().put("name", seg).put("mimeType", FOLDER_MIME).put("parents", JSONArray().put(parentId)).toString().toByteArray(Charsets.UTF_8)) }
                val cc = c.responseCode
                val cb = (if (cc < 400) c.inputStream else c.errorStream)?.use { String(it.readBytes(), Charsets.UTF_8) }.orEmpty()
                if (cc == 401) throw RetryUnauthorized()
                if (cc == 403) throw DriveAuthException(cc, "Drive mkdir HTTP 403: ${cb.take(200)}")
                if (cc !in 200..201) throw IOException("Drive mkdir HTTP $cc: ${cb.take(200)}")
                JSONObject(cb).getString("id")
            }
            folderCache[key] = resolvedId
            parentId = resolvedId
        }
        return parentId
    }

    fun uploadOgg(server: String, token: String, fallbackDevice: String, file: File, remoteName: String, dayFolder: String): String {
        val cfg = parseConfig(server, token, fallbackDevice)
        val parts = cfg.folder.split('/').filter { it.isNotBlank() } + dayFolder
        for (attempt in 0..1) {
            try {
                val accessToken = getAccessToken(cfg, forceRefresh = attempt > 0)
                val folderId = ensureFolderPath(cfg, accessToken, parts)
                val initConn = URL("https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&fields=id,name,size").openConnection() as HttpURLConnection
                initConn.requestMethod = "POST"; initConn.connectTimeout = 20_000; initConn.readTimeout = 30_000; initConn.doOutput = true
                initConn.setRequestProperty("Authorization", "Bearer $accessToken")
                initConn.setRequestProperty("Content-Type", "application/json; charset=UTF-8")
                initConn.setRequestProperty("X-Upload-Content-Type", "audio/ogg")
                initConn.setRequestProperty("X-Upload-Content-Length", file.length().toString())
                initConn.outputStream.use { it.write(JSONObject().put("name", remoteName).put("parents", JSONArray().put(folderId)).toString().toByteArray(Charsets.UTF_8)) }
                val ic = initConn.responseCode
                val ib = (if (ic < 400) initConn.inputStream else initConn.errorStream)?.use { String(it.readBytes(), Charsets.UTF_8) }.orEmpty()
                if (ic == 401) throw RetryUnauthorized()
                if (ic == 403) throw DriveAuthException(ic, "Drive init HTTP 403: ${ib.take(200)}")
                if (ic !in 200..201) throw IOException("Drive init HTTP $ic: ${ib.take(200)}")
                val uploadUri = initConn.getHeaderField("Location") ?: throw IOException("Drive resumable upload missing Location header")
                val putConn = URL(uploadUri).openConnection() as HttpURLConnection
                putConn.requestMethod = "PUT"; putConn.connectTimeout = 20_000; putConn.readTimeout = 120_000; putConn.doOutput = true
                putConn.setFixedLengthStreamingMode(file.length())
                putConn.setRequestProperty("Content-Type", "audio/ogg")
                putConn.outputStream.use { out ->
                    FileInputStream(file).use { input ->
                        val buf = ByteArray(65536)
                        while (true) { val n = input.read(buf); if (n <= 0) break; out.write(buf, 0, n) }
                    }
                }
                val pc = putConn.responseCode
                val pb = (if (pc < 400) putConn.inputStream else putConn.errorStream)?.use { String(it.readBytes(), Charsets.UTF_8) }.orEmpty()
                if (pc == 401) throw RetryUnauthorized()
                if (pc == 403) throw DriveAuthException(pc, "Drive upload HTTP 403: ${pb.take(200)}")
                if (pc !in 200..201) throw IOException("Drive upload HTTP $pc: ${pb.take(200)}")
                return runCatching { JSONObject(pb).optString("id", "") }.getOrDefault("")
            } catch (_: RetryUnauthorized) {
                synchronized(tokenLock) { cachedAccessToken = null }
                if (attempt == 1) throw DriveAuthException(401, "Drive HTTP 401 after token refresh")
            }
        }
        throw IOException("Drive upload failed unexpectedly")
    }
}
