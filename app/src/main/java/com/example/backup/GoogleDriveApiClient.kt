package com.example.backup

import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okio.BufferedSink
import org.json.JSONArray
import org.json.JSONObject

sealed class DriveApiException(message: String, cause: Throwable? = null) : IOException(message, cause)

class DriveUnauthorizedException(
    message: String = "Google Drive authorization expired. Please reconnect your account."
) : DriveApiException(message)

class DriveNotFoundException(
    message: String = "Backup file was not found in Google Drive."
) : DriveApiException(message)

class DriveNetworkException(
    message: String = "Network error while communicating with Google Drive.",
    cause: Throwable? = null
) : DriveApiException(message, cause)

class DriveHttpException(
    val statusCode: Int,
    message: String
) : DriveApiException(message)

/**
 * Narrow Google Drive REST v3 `appDataFolder` client interface.
 * Cannot read or write regular user files outside the hidden application data folder.
 */
interface DriveAppDataClient {
    suspend fun fetchAccountInfo(accessToken: String): DriveAccountInfo

    suspend fun listFiles(
        accessToken: String,
        namePrefix: String? = null
    ): List<BackupDriveFile>

    suspend fun uploadFile(
        accessToken: String,
        fileName: String,
        mimeType: String,
        appProperties: Map<String, String>,
        sourceFile: File,
        expectedSizeBytes: Long,
        onBytesWritten: (Long) -> Unit = {}
    ): BackupDriveFile

    suspend fun uploadBytes(
        accessToken: String,
        fileName: String,
        mimeType: String,
        appProperties: Map<String, String>,
        content: ByteArray
    ): BackupDriveFile

    /**
     * Atomically updates an existing file's `appProperties` and content via Drive REST v3
     * `PATCH /upload/drive/v3/files/{fileId}?uploadType=multipart`.
     */
    suspend fun updateFileMetadataAndContent(
        accessToken: String,
        fileId: String,
        mimeType: String,
        appProperties: Map<String, String>,
        content: ByteArray
    ): BackupDriveFile

    suspend fun downloadFile(
        accessToken: String,
        fileId: String,
        destinationFile: File,
        onBytesRead: (Long) -> Unit = {}
    ): Long

    suspend fun downloadBytes(
        accessToken: String,
        fileId: String,
        maxBytes: Long = MAX_MANIFEST_SIZE_BYTES
    ): ByteArray

    suspend fun getFileMetadata(
        accessToken: String,
        fileId: String
    ): BackupDriveFile

    suspend fun deleteFile(
        accessToken: String,
        fileId: String
    )
}

/**
 * OkHttp implementation of [DriveAppDataClient].
 *
 * SECURITY:
 * - Zero `HttpLoggingInterceptor` attached (Authorization headers and payloads are never logged).
 * - Uses 64 KiB streaming buffers for file uploads and downloads to keep memory bounded.
 * - Strictly targets `spaces=appDataFolder` and `parents: ["appDataFolder"]`.
 */
class OkHttpDriveAppDataClient(
    private val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(20, TimeUnit.SECONDS)
        .readTimeout(60, TimeUnit.SECONDS)
        .writeTimeout(60, TimeUnit.SECONDS)
        .build()
) : DriveAppDataClient {

    override suspend fun fetchAccountInfo(accessToken: String): DriveAccountInfo =
        withContext(Dispatchers.IO) {
            val url = "$DRIVE_API_BASE/about".toHttpUrl().newBuilder()
                .addQueryParameter("fields", "user(emailAddress,displayName)")
                .build()
            val request = Request.Builder()
                .url(url)
                .header("Authorization", "Bearer $accessToken")
                .get()
                .build()
            executeForString(request).let { body ->
                val user = JSONObject(body).optJSONObject("user")
                DriveAccountInfo(
                    emailAddress = user?.optString("emailAddress", "").orEmpty(),
                    displayName = user?.optString("displayName", "").orEmpty()
                )
            }
        }

    override suspend fun listFiles(
        accessToken: String,
        namePrefix: String?
    ): List<BackupDriveFile> = withContext(Dispatchers.IO) {
        val results = mutableListOf<BackupDriveFile>()
        var pageToken: String? = null
        val escapedPrefix = namePrefix
            ?.also { prefix ->
                if (prefix.any { it.code < 0x20 || it.code == 0x7F }) {
                    throw DriveHttpException(400, "Invalid control character in backup search prefix.")
                }
            }
            ?.replace("\\", "\\\\")
            ?.replace("'", "\\'")
        val query = if (!escapedPrefix.isNullOrBlank()) {
            "name contains '$escapedPrefix' and trashed = false"
        } else {
            "trashed = false"
        }

        do {
            val urlBuilder = "$DRIVE_API_BASE/files".toHttpUrl().newBuilder()
                .addQueryParameter("spaces", APP_DATA_SPACE)
                .addQueryParameter("pageSize", "100")
                .addQueryParameter("q", query)
                .addQueryParameter("fields", "nextPageToken,files(id,name,size,modifiedTime,appProperties)")
            if (!pageToken.isNullOrBlank()) {
                urlBuilder.addQueryParameter("pageToken", pageToken)
            }
            val request = Request.Builder()
                .url(urlBuilder.build())
                .header("Authorization", "Bearer $accessToken")
                .get()
                .build()

            val responseJson = JSONObject(executeForString(request))
            val filesArray: JSONArray = responseJson.optJSONArray("files") ?: JSONArray()
            for (i in 0 until filesArray.length()) {
                val obj = filesArray.optJSONObject(i) ?: continue
                val parsed = parseDriveFile(obj)
                if (namePrefix.isNullOrBlank() || parsed.name.startsWith(namePrefix)) {
                    results += parsed
                }
            }
            pageToken = responseJson.optString("nextPageToken", "").ifBlank { null }
        } while (pageToken != null)

        results
    }

    override suspend fun uploadFile(
        accessToken: String,
        fileName: String,
        mimeType: String,
        appProperties: Map<String, String>,
        sourceFile: File,
        expectedSizeBytes: Long,
        onBytesWritten: (Long) -> Unit
    ): BackupDriveFile = withContext(Dispatchers.IO) {
        val metadataJson = buildMetadataJson(fileName, appProperties)
        val contentMediaType = mimeType.toMediaType()
        val streamingBody = object : RequestBody() {
            override fun contentType(): MediaType = contentMediaType
            override fun contentLength(): Long = expectedSizeBytes

            override fun writeTo(sink: BufferedSink) {
                val buffer = ByteArray(BACKUP_STREAM_BUFFER_BYTES)
                var written = 0L
                BufferedInputStream(sourceFile.inputStream(), BACKUP_STREAM_BUFFER_BYTES).use { input ->
                    while (true) {
                        val read = input.read(buffer)
                        if (read == -1) break
                        sink.write(buffer, 0, read)
                        written += read
                        onBytesWritten(written)
                    }
                }
            }
        }
        executeMultipartUpload(accessToken, metadataJson, streamingBody)
    }

    override suspend fun uploadBytes(
        accessToken: String,
        fileName: String,
        mimeType: String,
        appProperties: Map<String, String>,
        content: ByteArray
    ): BackupDriveFile = withContext(Dispatchers.IO) {
        val metadataJson = buildMetadataJson(fileName, appProperties)
        val body = content.toRequestBody(mimeType.toMediaType())
        executeMultipartUpload(accessToken, metadataJson, body)
    }

    override suspend fun updateFileMetadataAndContent(
        accessToken: String,
        fileId: String,
        mimeType: String,
        appProperties: Map<String, String>,
        content: ByteArray
    ): BackupDriveFile = withContext(Dispatchers.IO) {
        val metadataJson = buildPatchMetadataJson(appProperties)
        val contentBody = content.toRequestBody(mimeType.toMediaType())
        val multipartBody = MultipartBody.Builder()
            .setType(MULTIPART_RELATED)
            .addPart(metadataJson.toRequestBody(JSON_MEDIA_TYPE))
            .addPart(contentBody)
            .build()

        val url = buildFileUrl(DRIVE_UPLOAD_BASE, fileId)
            .addQueryParameter("uploadType", "multipart")
            .addQueryParameter("fields", "id,name,size,modifiedTime,appProperties")
            .build()

        val request = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $accessToken")
            .patch(multipartBody)
            .build()

        parseDriveFile(JSONObject(executeForString(request)))
    }

    override suspend fun downloadFile(
        accessToken: String,
        fileId: String,
        destinationFile: File,
        onBytesRead: (Long) -> Unit
    ): Long = withContext(Dispatchers.IO) {
        val url = buildFileUrl(DRIVE_API_BASE, fileId)
            .addQueryParameter("alt", "media")
            .build()
        val request = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $accessToken")
            .get()
            .build()

        try {
            httpClient.newCall(request).execute().use { response ->
                throwIfError(response.code)
                val body = response.body ?: throw DriveNetworkException("Empty response from Google Drive.")
                destinationFile.parentFile?.mkdirs()
                val buffer = ByteArray(BACKUP_STREAM_BUFFER_BYTES)
                var totalRead = 0L
                BufferedInputStream(body.byteStream(), BACKUP_STREAM_BUFFER_BYTES).use { input ->
                    BufferedOutputStream(destinationFile.outputStream(), BACKUP_STREAM_BUFFER_BYTES).use { output ->
                        while (true) {
                            val read = input.read(buffer)
                            if (read == -1) break
                            output.write(buffer, 0, read)
                            totalRead += read
                            onBytesRead(totalRead)
                        }
                        output.flush()
                    }
                }
                totalRead
            }
        } catch (e: DriveApiException) {
            throw e
        } catch (e: IOException) {
            throw DriveNetworkException("Network error while downloading from Google Drive.", e)
        }
    }

    override suspend fun downloadBytes(
        accessToken: String,
        fileId: String,
        maxBytes: Long
    ): ByteArray = withContext(Dispatchers.IO) {
        val url = buildFileUrl(DRIVE_API_BASE, fileId)
            .addQueryParameter("alt", "media")
            .build()
        val request = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $accessToken")
            .get()
            .build()

        try {
            httpClient.newCall(request).execute().use { response ->
                throwIfError(response.code)
                val body = response.body ?: throw DriveNetworkException("Empty response from Google Drive.")
                val buffer = ByteArray(BACKUP_STREAM_BUFFER_BYTES)
                val out = ByteArrayOutputStream()
                var totalRead = 0L
                BufferedInputStream(body.byteStream(), BACKUP_STREAM_BUFFER_BYTES).use { input ->
                    while (true) {
                        val read = input.read(buffer)
                        if (read == -1) break
                        totalRead += read
                        if (totalRead > maxBytes) {
                            throw DriveHttpException(413, "Backup manifest exceeds safe size limit.")
                        }
                        out.write(buffer, 0, read)
                    }
                }
                out.toByteArray()
            }
        } catch (e: DriveApiException) {
            throw e
        } catch (e: IOException) {
            throw DriveNetworkException("Network error while downloading manifest from Google Drive.", e)
        }
    }

    override suspend fun getFileMetadata(
        accessToken: String,
        fileId: String
    ): BackupDriveFile = withContext(Dispatchers.IO) {
        val url = buildFileUrl(DRIVE_API_BASE, fileId)
            .addQueryParameter("fields", "id,name,size,modifiedTime,appProperties")
            .build()
        val request = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $accessToken")
            .get()
            .build()
        parseDriveFile(JSONObject(executeForString(request)))
    }

    override suspend fun deleteFile(
        accessToken: String,
        fileId: String
    ) = withContext(Dispatchers.IO) {
        val url = buildFileUrl(DRIVE_API_BASE, fileId).build()
        val request = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $accessToken")
            .delete()
            .build()
        try {
            httpClient.newCall(request).execute().use { response ->
                if (response.code == 404) return@withContext // Already removed
                throwIfError(response.code)
            }
        } catch (e: DriveApiException) {
            throw e
        } catch (e: IOException) {
            throw DriveNetworkException("Network error while deleting file from Google Drive.", e)
        }
    }

    private fun buildFileUrl(baseUrl: String, fileId: String): okhttp3.HttpUrl.Builder {
        val cleanId = fileId.trim()
        if (cleanId.isEmpty() ||
            cleanId == "." ||
            cleanId == ".." ||
            cleanId.contains('/') ||
            cleanId.contains('\\') ||
            cleanId.any { it.code < 0x20 || it.code == 0x7F }
        ) {
            throw DriveHttpException(400, "Invalid Google Drive file identifier.")
        }
        return baseUrl.toHttpUrl().newBuilder()
            .addPathSegment("files")
            .addPathSegment(cleanId)
    }

    private fun executeMultipartUpload(
        accessToken: String,
        metadataJson: String,
        contentBody: RequestBody
    ): BackupDriveFile {
        val multipartBody = MultipartBody.Builder()
            .setType(MULTIPART_RELATED)
            .addPart(metadataJson.toRequestBody(JSON_MEDIA_TYPE))
            .addPart(contentBody)
            .build()

        val url = "$DRIVE_UPLOAD_BASE/files".toHttpUrl().newBuilder()
            .addQueryParameter("uploadType", "multipart")
            .addQueryParameter("fields", "id,name,size,modifiedTime,appProperties")
            .build()

        val request = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer $accessToken")
            .post(multipartBody)
            .build()

        return parseDriveFile(JSONObject(executeForString(request)))
    }

    private fun executeForString(request: Request): String {
        return try {
            httpClient.newCall(request).execute().use { response ->
                throwIfError(response.code)
                response.body?.string().orEmpty()
            }
        } catch (e: DriveApiException) {
            throw e
        } catch (e: IOException) {
            throw DriveNetworkException("Network error while connecting to Google Drive.", e)
        }
    }

    private fun throwIfError(statusCode: Int) {
        if (statusCode in 200..299) return
        throw when (statusCode) {
            401 -> DriveUnauthorizedException()
            404 -> DriveNotFoundException()
            403 -> DriveHttpException(
                statusCode,
                "Google Drive access was denied. Check Drive API and appDataFolder permission."
            )
            429 -> DriveHttpException(
                statusCode,
                "Google Drive rate limit reached. Please try again shortly."
            )
            in 500..599 -> DriveHttpException(
                statusCode,
                "Google Drive is temporarily unavailable (HTTP $statusCode)."
            )
            else -> DriveHttpException(
                statusCode,
                "Google Drive request failed (HTTP $statusCode)."
            )
        }
    }

    private fun buildMetadataJson(fileName: String, appProperties: Map<String, String>): String {
        val json = JSONObject()
        json.put("name", fileName)
        json.put("parents", JSONArray().put(APP_DATA_SPACE))
        if (appProperties.isNotEmpty()) {
            val props = JSONObject()
            appProperties.forEach { (k, v) -> props.put(k, v) }
            json.put("appProperties", props)
        }
        return json.toString()
    }

    private fun buildPatchMetadataJson(appProperties: Map<String, String>): String {
        val json = JSONObject()
        if (appProperties.isNotEmpty()) {
            val props = JSONObject()
            appProperties.forEach { (k, v) -> props.put(k, v) }
            json.put("appProperties", props)
        }
        return json.toString()
    }

    private fun parseDriveFile(obj: JSONObject): BackupDriveFile {
        val propsObj = obj.optJSONObject("appProperties")
        val propsMap = mutableMapOf<String, String>()
        if (propsObj != null) {
            val keys = propsObj.keys()
            while (keys.hasNext()) {
                val key = keys.next()
                propsMap[key] = propsObj.optString(key, "")
            }
        }
        val modifiedMillis = parseIsoTimestampMillis(obj.optString("modifiedTime", ""))
        return BackupDriveFile(
            id = obj.optString("id", ""),
            name = obj.optString("name", ""),
            sizeBytes = obj.optString("size", "0").toLongOrNull() ?: 0L,
            modifiedTimeMillis = modifiedMillis,
            appProperties = propsMap
        )
    }

    private fun parseIsoTimestampMillis(iso: String): Long {
        if (iso.isBlank()) return 0L
        val formats = listOf(
            "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'",
            "yyyy-MM-dd'T'HH:mm:ss'Z'"
        )
        for (pattern in formats) {
            val parsed = runCatching {
                SimpleDateFormat(pattern, Locale.US).apply {
                    timeZone = TimeZone.getTimeZone("UTC")
                }.parse(iso)?.time
            }.getOrNull()
            if (parsed != null) return parsed
        }
        return 0L
    }

    companion object {
        private const val DRIVE_API_BASE = "https://www.googleapis.com/drive/v3"
        private const val DRIVE_UPLOAD_BASE = "https://www.googleapis.com/upload/drive/v3"
        private const val APP_DATA_SPACE = "appDataFolder"
        private val JSON_MEDIA_TYPE = "application/json; charset=UTF-8".toMediaType()
        private val MULTIPART_RELATED = "multipart/related".toMediaType()
    }
}
