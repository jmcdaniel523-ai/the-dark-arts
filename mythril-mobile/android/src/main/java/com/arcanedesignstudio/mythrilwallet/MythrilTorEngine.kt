package com.arcanedesignstudio.mythrilwallet

import android.content.Context
import android.os.Handler
import android.os.Looper
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.io.OutputStreamWriter
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.regex.Pattern

/**
 * Embedded native Tor daemon (libtor.so from info.guardianproject:tor-android:0.4.8.16)
 * for Mythril Wallet & Dark Arts Atomic Swap Exchange.
 * Routes Electrum and ASB .onion RPC strictly over 127.0.0.1:9050 SOCKS5 with unresolved
 * hostnames so Android OS DNS never sees any .onion or wallet server query.
 */
class MythrilTorEngine(
    private val context: Context,
    private val onStateChanged: (progress: Int, statusText: String, ready: Boolean) -> Unit
) {
    companion object {
        const val SOCKS_PORT = 9050
        const val CONTROL_PORT = 9051
        private val BOOTSTRAP_REGEX = Pattern.compile("Bootstrapped (\\d+)% \\(([^)]+)\\): (.+)")
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private val running = AtomicBoolean(false)
    private val bootstrapPct = AtomicInteger(0)
    @Volatile
    private var torProcess: Process? = null
    private lateinit var torDataDir: File

    val isReady: Boolean
        get() = running.get() && bootstrapPct.get() >= 100

    fun start() {
        if (!running.compareAndSet(false, true)) return
        bootstrapPct.set(0)
        emitState(0, "Starting embedded Tor engine for Mythril Wallet...", false)

        Thread({
            try {
                val nativeLibDir = File(context.applicationInfo.nativeLibraryDir)
                val torBinary = File(nativeLibDir, "libtor.so")
                if (!torBinary.exists()) {
                    running.set(false)
                    emitState(0, "libtor.so missing — wallet locked to offline mode", false)
                    return@Thread
                }
                torBinary.setExecutable(true, true)

                val torRoot = File(context.filesDir, "mythril_tor")
                torDataDir = File(torRoot, "data")
                torDataDir.mkdirs()

                val torrcFile = File(torRoot, "torrc")
                torrcFile.writeText(
                    """
                    SocksPort 127.0.0.1:$SOCKS_PORT
                    ControlPort 127.0.0.1:$CONTROL_PORT
                    CookieAuthentication 1
                    DataDirectory ${torDataDir.absolutePath}
                    AvoidDiskWrites 1
                    ClientUseIPv6 0
                    Log notice stdout
                    """.trimIndent() + "\n"
                )

                val pb = ProcessBuilder(torBinary.absolutePath, "-f", torrcFile.absolutePath)
                pb.directory(torRoot)
                pb.redirectErrorStream(true)
                val env = pb.environment()
                env["LD_LIBRARY_PATH"] = nativeLibDir.absolutePath
                env["HOME"] = torRoot.absolutePath

                val proc = pb.start()
                torProcess = proc
                emitState(5, "Tor daemon running — establishing encrypted wallet circuits...", false)

                BufferedReader(InputStreamReader(proc.inputStream)).use { reader ->
                    while (running.get()) {
                        val txt = reader.readLine() ?: break
                        val m = BOOTSTRAP_REGEX.matcher(txt)
                        if (m.find()) {
                            val pct = m.group(1)?.toIntOrNull() ?: bootstrapPct.get()
                            val summary = m.group(3) ?: "Connecting"
                            bootstrapPct.set(pct)
                            emitState(
                                pct,
                                if (pct >= 100) "Tor 100% Ready — Electrum & Atomic Swap SOCKS5 active" else "Tor $pct% — $summary",
                                pct >= 100
                            )
                        }
                    }
                }
            } catch (e: Exception) {
                emitState(0, "Tor daemon stopped: ${e.message ?: "error"}", false)
            } finally {
                running.set(false)
                bootstrapPct.set(0)
                emitState(0, "Tor daemon offline — fail-closed active", false)
            }
        }, "Mythril-TorDaemon").start()
    }

    /**
     * Pings a v3 .onion Electrum or ASB Swap endpoint strictly through Tor SOCKS5
     * using InetSocketAddress.createUnresolved so zero local DNS leaks can occur.
     */
    fun pingOnionOverTor(onionHost: String, port: Int): String {
        val clean = onionHost.trim().lowercase()
        if (!clean.endsWith(".onion") || clean.length != 62) {
            return "ERROR: Rejected non-v3-.onion host on native Tor bridge."
        }
        if (port !in 1..65535) return "ERROR: Invalid port."
        if (!isReady) return "ERROR: Fail-closed — Tor circuit still bootstrapping (${bootstrapPct.get()}%)."
        return try {
            val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", SOCKS_PORT))
            Socket(proxy).use { sock ->
                val unresolved = InetSocketAddress.createUnresolved(clean, port)
                sock.connect(unresolved, 8000)
                "Connected over Tor SOCKS5 to $clean:$port (zero OS DNS leak)."
            }
        } catch (e: Exception) {
            "ERROR: Tor SOCKS5 connection failed (${e.message ?: "peer unreachable"})."
        }
    }

    fun sendNewNymSync(): String {
        return try {
            if (!::torDataDir.isInitialized) return "ERROR: Tor data directory not ready."
            val cookieFile = File(torDataDir, "control_auth_cookie")
            if (!cookieFile.exists()) return "ERROR: Tor control cookie not ready."
            val cookieHex = cookieFile.readBytes().joinToString("") { "%02x".format(it) }
            Socket().use { sock ->
                sock.connect(InetSocketAddress("127.0.0.1", CONTROL_PORT), 3000)
                sock.soTimeout = 3000
                val writer = OutputStreamWriter(sock.getOutputStream(), Charsets.UTF_8)
                val reader = BufferedReader(InputStreamReader(sock.getInputStream(), Charsets.UTF_8))
                writer.write("AUTHENTICATE $cookieHex\r\n")
                writer.flush()
                val auth = reader.readLine() ?: ""
                if (!auth.startsWith("250")) return "ERROR: Tor auth failed: $auth"
                writer.write("SIGNAL NEWNYM\r\n")
                writer.flush()
                val nym = reader.readLine() ?: ""
                writer.write("QUIT\r\n")
                writer.flush()
                if (nym.startsWith("250")) "New Tor Identity active — wallet circuits rotated." else "ERROR: NEWNYM failed: $nym"
            }
        } catch (e: Exception) {
            "ERROR: NEWNYM error: ${e.message ?: "unavailable"}"
        }
    }

    fun stop() {
        running.set(false)
        bootstrapPct.set(0)
        try {
            torProcess?.destroy()
        } catch (_: Exception) {
        }
        torProcess = null
    }

    private fun emitState(pct: Int, status: String, ready: Boolean) {
        mainHandler.post { onStateChanged(pct, status, ready) }
    }
}
