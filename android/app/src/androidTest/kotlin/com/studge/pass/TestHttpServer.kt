package com.studge.pass

import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * Minimal loopback HTTP server for the Phase 13b autofill smoke test.
 * Serves a single login page (and a stub for the form action) on an
 * ephemeral 127.0.0.1 port so the debug WebView has a real web origin —
 * end-to-end through a genuine browser-reported origin. Note (corrected
 * 2026-12-30, R-1301): a plain app CAN fake origin strings via
 * setWebDomain — which is why the service verifies the caller (D-1318)
 * rather than trusting structure strings; this server exists for the
 * happy path.
 *
 * Test only; binds loopback, serves static strings, no secrets.
 * #156: the bind host is a parameter so a test can run several servers on
 * distinct loopback IPs (127.0.0.2, 127.0.0.3, ...) and treat each as a
 * genuinely different web origin; the default server is also reachable as
 * "localhost" (a second origin name for the same socket).
 */
class TestHttpServer(bindHost: String = "127.0.0.1") {

    private val server = ServerSocket(0, 8, java.net.InetAddress.getByName(bindHost))
    private val running = java.util.concurrent.atomic.AtomicBoolean(true)
    private var thread: Thread? = null

    val port: Int get() = server.localPort

    /** Patterned demo credentials page; no real data. */
    private val loginPage = """
        <!DOCTYPE html>
        <html><head><title>Demo Login</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        </head>
        <body>
        <form id="login" action="/submit" method="get">
          <input id="username" type="text" name="username" autocomplete="username">
          <input id="password" type="password" name="password" autocomplete="current-password">
          <button id="submit" type="submit">Log in</button>
        </form>
        </body></html>
    """.trimIndent()

    private val submittedPage = """
        <!DOCTYPE html>
        <html><head><title>Submitted</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        </head>
        <body><p id="done">submitted</p></body></html>
    """.trimIndent()

    fun start() {
        thread = thread(name = "test-http-server", isDaemon = true) {
            while (running.get()) {
                try {
                    val socket = server.accept()
                    handle(socket)
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }
    }

    private fun handle(socket: Socket) {
        try {
            socket.soTimeout = 5_000
            val reader = BufferedReader(InputStreamReader(socket.getInputStream()))
            val requestLine = reader.readLine() ?: return
            // Drain headers so the client can finish its request.
            while (true) {
                val line = reader.readLine() ?: break
                if (line.isEmpty()) break
            }
            val body = if (requestLine.contains("/submit")) submittedPage else loginPage
            val bytes = body.toByteArray()
            val out = socket.getOutputStream()
            out.write(
                ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: ${bytes.size}\r\n" +
                    "Connection: close\r\n\r\n").toByteArray()
            )
            out.write(bytes)
            out.flush()
        } finally {
            runCatching { socket.close() }
        }
    }

    fun stop() {
        running.set(false)
        runCatching { server.close() }
        thread?.join(2_000)
    }
}

/** Runs [block] on the main thread and waits for it (test helper). */
fun runOnMainSync(block: () -> Unit) {
    val latch = CountDownLatch(1)
    androidx.test.platform.app.InstrumentationRegistry.getInstrumentation().runOnMainSync {
        try {
            block()
        } finally {
            latch.countDown()
        }
    }
    latch.await(10, TimeUnit.SECONDS)
}
