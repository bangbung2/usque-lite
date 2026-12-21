package id.usque.lite;

import android.content.Context;
import android.util.Base64;
import org.json.JSONObject;

import java.io.*;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.text.SimpleDateFormat;
import java.util.*;
import javax.net.ssl.HttpsURLConnection;

final class Account {
    private static final String API = "https://api.cloudflareclient.com/v0a4471/reg";

    private static File file(Context c) {
        return new File(c.getNoBackupFilesDir(), "config.json");
    }

    static JSONObject load(Context c) {
        try {
            return new JSONObject(new String(Files.readAllBytes(file(c).toPath()), StandardCharsets.UTF_8));
        } catch (Exception e) {
            return null;
        }
    }

    private static void save(Context c, JSONObject o) throws Exception {
        Files.write(file(c).toPath(), o.toString().getBytes(StandardCharsets.UTF_8));
    }

    private static String b64(byte[] data) {
        return Base64.encodeToString(data, Base64.NO_WRAP);
    }

    private static JSONObject call(String method, String url, String token, JSONObject body) throws Exception {
        HttpsURLConnection h = (HttpsURLConnection) new URL(url).openConnection();
        h.setRequestMethod(method);
        h.setConnectTimeout(15000);
        h.setReadTimeout(15000);
        h.setRequestProperty("User-Agent", "WARP for Android");
        h.setRequestProperty("CF-Client-Version", "a-6.35-4471");
        h.setRequestProperty("Content-Type", "application/json; charset=UTF-8");
        if (token != null) h.setRequestProperty("Authorization", "Bearer " + token);
        h.setDoOutput(true);
        try (OutputStream out = h.getOutputStream()) {
            out.write(body.toString().getBytes(StandardCharsets.UTF_8));
        }
        int code = h.getResponseCode();
        InputStream in = code < 300 ? h.getInputStream() : h.getErrorStream();
        String text = "";
        if (in != null) {
            try (Scanner s = new Scanner(in, "UTF-8").useDelimiter("\\A")) {
                if (s.hasNext()) text = s.next();
            }
        }
        if (code >= 300) throw new IOException("HTTP " + code + ": " + text);
        return new JSONObject(text);
    }

    static JSONObject register(Context c) throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] wg = new byte[32];
        random.nextBytes(wg);
        String tos = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSXXX", Locale.US).format(new Date());

        JSONObject reg = call("POST", API, null, new JSONObject()
                .put("key", b64(wg))
                .put("install_id", "")
                .put("fcm_token", "")
                .put("tos", tos)
                .put("model", "PC")
                .put("serial_number", Long.toHexString(random.nextLong()))
                .put("os_version", "")
                .put("key_type", "curve25519")
                .put("tunnel_type", "wireguard")
                .put("locale", "en-US"));
        String id = reg.getString("id");
        String token = reg.getString("token");

        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = gen.generateKeyPair();

        JSONObject dev = call("PATCH", API + "/" + id, token, new JSONObject()
                .put("key", b64(pair.getPublic().getEncoded()))
                .put("key_type", "secp256r1")
                .put("tunnel_type", "masque"));
        JSONObject config = dev.getJSONObject("config");
        JSONObject peer = config.getJSONArray("peers").getJSONObject(0);
        JSONObject ip = config.getJSONObject("interface").getJSONObject("addresses");

        JSONObject out = new JSONObject()
                .put("id", id)
                .put("token", token)
                .put("private_key", b64(pair.getPrivate().getEncoded()))
                .put("server_public_key", peer.getString("public_key"))
                .put("endpoint_v4", peer.getJSONObject("endpoint").getString("v4").replaceAll(":\\d+$", ""))
                .put("ipv4", ip.getString("v4"))
                .put("ipv6", ip.getString("v6"));
        save(c, out);
        return out;
    }

    static void license(Context c, String key) throws Exception {
        JSONObject a = load(c);
        if (a == null) throw new IOException("Daftar akun dulu");
        call("PUT", API + "/" + a.getString("id") + "/account", a.getString("token"),
                new JSONObject().put("license", key));
    }
}
