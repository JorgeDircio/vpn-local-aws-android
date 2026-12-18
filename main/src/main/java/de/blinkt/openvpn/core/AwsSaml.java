/*
 * AWS Client VPN SAML (auth-federate) support.
 *
 * AWS Client VPN endpoints with SAML federated authentication use a two step
 * login on top of OpenVPN:
 *
 *  1. The client connects with username "N/A" and password "ACS::35001".
 *     The server rejects it with AUTH_FAILED,CRV1:R:<session id>:<b64 user>:<SAML login URL>.
 *  2. The user logs in with the identity provider in a browser. The identity
 *     provider posts the SAMLResponse to http://127.0.0.1:35001/.
 *  3. The client connects again, to the same server IP, with username "N/A"
 *     and password "CRV1::<session id>::<url encoded SAMLResponse>".
 *
 * Distributed under the GNU GPL v2 with additional terms, like the rest of this app.
 */

package de.blinkt.openvpn.core;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.text.TextUtils;

import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UnsupportedEncodingException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class AwsSaml {
    public static final String USERNAME = "N/A";
    public static final String FIRST_PASSWORD = "ACS::35001";
    public static final int ACS_PORT = 35001;

    private static final Pattern CRV1 = Pattern.compile("CRV1:([^:]*):([^:]+):([^:]*):(https?://[^'\\]\\s]+)");
    private static final Pattern REMOTE = Pattern.compile("(?m)^remote\\s+(\\S+)(\\s+\\d+.*)?$");
    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");

    /** Callback used to hand the final credentials to a waiting OpenVPN process. */
    public interface CredentialsSink {
        void sendAwsCredentials(String username, String password);
    }

    private static final Object LOCK = new Object();
    private static String sPendingPassword;
    private static CredentialsSink sWaitingSink;
    private static boolean sLoginInProgress;
    private static long sLoginStarted;
    private static final long LOGIN_TIMEOUT_MS = 5 * 60 * 1000;
    private static String sSessionId;
    private static Thread sServerThread;
    private static ServerSocket sServerSocket;

    private AwsSaml() {
    }

    /** Called when OpenVPN asks for the 'Auth' username/password. */
    public static void onPasswordNeeded(CredentialsSink sink) {
        String pw;
        synchronized (LOCK) {
            if (sPendingPassword != null) {
                pw = sPendingPassword;
                sPendingPassword = null;
                sLoginInProgress = false;
                sWaitingSink = null;
            } else if (sLoginInProgress && System.currentTimeMillis() - sLoginStarted < LOGIN_TIMEOUT_MS) {
                VpnStatus.logInfo("AWS SAML: esperando el inicio de sesion en el navegador");
                sWaitingSink = sink;
                return;
            } else {
                pw = FIRST_PASSWORD;
            }
        }
        sink.sendAwsCredentials(USERNAME, pw);
    }

    /**
     * Called with the text of an AUTH_FAILED reason. Returns true if it was an AWS SAML
     * challenge and the login was started.
     */
    public static boolean onAuthFailed(OpenVPNService service, String reason) {
        if (reason == null)
            return false;
        Matcher m = CRV1.matcher(reason);
        if (!m.find())
            return false;

        String sid = m.group(2);
        String url = m.group(4);
        synchronized (LOCK) {
            sSessionId = sid;
            sPendingPassword = null;
            sLoginInProgress = true;
            sLoginStarted = System.currentTimeMillis();
            sWaitingSink = null;
        }
        VpnStatus.logInfo("AWS SAML: URL de inicio de sesion: " + url);
        VpnStatus.logInfo("AWS SAML: se requiere inicio de sesion SSO");
        if (!startServer()) {
            synchronized (LOCK) {
                sLoginInProgress = false;
            }
            return false;
        }
        openBrowser(service, url);
        return true;
    }

    /** Reset all state, e.g. when the user disconnects. */
    public static void reset() {
        synchronized (LOCK) {
            sPendingPassword = null;
            sWaitingSink = null;
            sLoginInProgress = false;
            sSessionId = null;
        }
        stopServer();
    }

    private static void onSamlResponse(String samlResponse) {
        CredentialsSink sink;
        String pw;
        synchronized (LOCK) {
            if (sSessionId == null)
                return;
            try {
                pw = "CRV1::" + sSessionId + "::" + URLEncoder.encode(samlResponse, "UTF-8");
            } catch (UnsupportedEncodingException e) {
                throw new RuntimeException(e);
            }
            sink = sWaitingSink;
            sWaitingSink = null;
            if (sink == null) {
                sPendingPassword = pw;
            } else {
                sLoginInProgress = false;
            }
        }
        VpnStatus.logInfo("AWS SAML: respuesta SAML recibida, conectando");
        if (sink != null)
            sink.sendAwsCredentials(USERNAME, pw);
    }

    private static void openBrowser(OpenVPNService service, String url) {
        // Shows a notification and sets the status, so the user can always tap it
        service.trigger_sso("OPEN_URL:" + url);
        // Try to open the browser directly as well. This works while the app is visible.
        try {
            Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
            intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            service.startActivity(intent);
        } catch (RuntimeException e) {
            VpnStatus.logInfo("AWS SAML: toca la notificacion para iniciar sesion");
        }
    }

    /* ---------------- local HTTP server on 127.0.0.1:35001 ---------------- */

    private static synchronized boolean startServer() {
        if (sServerThread != null && sServerThread.isAlive())
            return true;
        try {
            ServerSocket ss = new ServerSocket();
            ss.setReuseAddress(true);
            ss.bind(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), ACS_PORT));
            sServerSocket = ss;
        } catch (IOException e) {
            VpnStatus.logException("AWS SAML: no se pudo abrir el puerto 35001", e);
            return false;
        }
        final ServerSocket ss = sServerSocket;
        sServerThread = new Thread(() -> serve(ss), "AwsSamlServer");
        sServerThread.setDaemon(true);
        sServerThread.start();
        return true;
    }

    private static synchronized void stopServer() {
        if (sServerSocket != null) {
            try {
                sServerSocket.close();
            } catch (IOException ignored) {
            }
        }
        sServerSocket = null;
        sServerThread = null;
    }

    private static void serve(ServerSocket ss) {
        while (!ss.isClosed()) {
            try (Socket s = ss.accept()) {
                s.setSoTimeout(30000);
                String saml = handleRequest(s);
                if (saml != null) {
                    onSamlResponse(saml);
                }
            } catch (IOException e) {
                if (!ss.isClosed())
                    VpnStatus.logDebug("AWS SAML server: " + e.getMessage());
            }
        }
    }

    private static String handleRequest(Socket s) throws IOException {
        InputStream in = new BufferedInputStream(s.getInputStream());
        String requestLine = readLine(in);
        if (requestLine == null)
            return null;
        int contentLength = 0;
        String line;
        while ((line = readLine(in)) != null && !line.isEmpty()) {
            int colon = line.indexOf(':');
            if (colon > 0 && line.substring(0, colon).trim().equalsIgnoreCase("content-length")) {
                try {
                    contentLength = Integer.parseInt(line.substring(colon + 1).trim());
                } catch (NumberFormatException ignored) {
                }
            }
        }

        String saml = null;
        String message;
        if (requestLine.startsWith("POST") && contentLength > 0 && contentLength < 4 * 1024 * 1024) {
            byte[] body = new byte[contentLength];
            int read = 0;
            while (read < contentLength) {
                int r = in.read(body, read, contentLength - read);
                if (r < 0)
                    break;
                read += r;
            }
            saml = formValue(new String(body, 0, read, StandardCharsets.US_ASCII), "SAMLResponse");
        }
        if (saml != null) {
            message = "Inicio de sesion correcto. Ya puedes cerrar esta ventana y regresar a la app VPN.";
        } else {
            message = "No se recibio la respuesta SAML. Intenta conectar de nuevo desde la app.";
        }

        String html = "<!DOCTYPE html><html><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
                + "<title>VPN</title></head><body style=\"font-family:sans-serif;padding:24px\">"
                + "<h2>" + message + "</h2></body></html>";
        byte[] bytes = html.getBytes(StandardCharsets.UTF_8);
        OutputStream out = s.getOutputStream();
        out.write(("HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: "
                + bytes.length + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        out.write(bytes);
        out.flush();
        return saml;
    }

    private static String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        int c;
        while ((c = in.read()) != -1) {
            if (c == '\n')
                break;
            if (c != '\r')
                bos.write(c);
            if (bos.size() > 64 * 1024)
                break;
        }
        if (c == -1 && bos.size() == 0)
            return null;
        return bos.toString("ISO-8859-1");
    }

    static String formValue(String body, String key) {
        for (String pair : body.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0)
                continue;
            try {
                String k = URLDecoder.decode(pair.substring(0, eq), "UTF-8");
                if (k.equals(key)) {
                    String v = URLDecoder.decode(pair.substring(eq + 1), "UTF-8");
                    return TextUtils.isEmpty(v) ? null : v;
                }
            } catch (UnsupportedEncodingException | IllegalArgumentException ignored) {
            }
        }
        return null;
    }

    /* ---------------- config rewriting ---------------- */

    private static String sPinnedHost;
    private static String sPinnedIp;

    /**
     * Both connections of the SAML login must reach the same server, so resolve the
     * random host name once and put the IP address into the config. Must not run on
     * the main thread.
     */
    public static String pinRemote(String config) {
        String out = config.replaceAll("(?m)^remote-random-hostname\\s*$", "");
        Matcher m = REMOTE.matcher(out);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String host = m.group(1);
            String rest = m.group(2) == null ? "" : m.group(2);
            String ip = IPV4.matcher(host).matches() ? host : resolve(host);
            m.appendReplacement(sb, Matcher.quoteReplacement("remote " + ip + rest));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    private static String resolve(String host) {
        synchronized (LOCK) {
            // Keep the same server while a SAML login is going on
            if ((sLoginInProgress || sPendingPassword != null) && host.equals(sPinnedHost) && sPinnedIp != null)
                return sPinnedIp;
        }
        byte[] rnd = new byte[12];
        new SecureRandom().nextBytes(rnd);
        StringBuilder prefix = new StringBuilder();
        for (byte b : rnd)
            prefix.append(String.format(Locale.US, "%02x", b));
        String name = prefix + "." + host;
        try {
            for (InetAddress a : InetAddress.getAllByName(name)) {
                if (a instanceof Inet4Address) {
                    synchronized (LOCK) {
                        sPinnedHost = host;
                        sPinnedIp = a.getHostAddress();
                    }
                    VpnStatus.logInfo("AWS SAML: servidor " + a.getHostAddress());
                    return a.getHostAddress();
                }
            }
        } catch (IOException e) {
            VpnStatus.logError("AWS SAML: no se pudo resolver " + host + ": " + e.getMessage());
        }
        return host;
    }

}
