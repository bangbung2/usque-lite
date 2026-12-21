package id.usque.lite;

import android.content.Intent;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;
import android.util.Base64;
import org.json.JSONObject;

public class TunnelService extends VpnService {
    static { System.loadLibrary("usque"); }

    static volatile String error = "";
    private volatile boolean running;
    private Thread worker;

    private native String tunnel(int fd, byte[] key, byte[] server, String ip);
    static native void halt();
    static native boolean connected();

    @Override public int onStartCommand(Intent intent, int flags, int id) {
        if (intent == null || "stop".equals(intent.getAction())) {
            shutdown();
            stopSelf();
            return START_NOT_STICKY;
        }
        if (worker != null && worker.isAlive()) return START_NOT_STICKY;
        running = true;
        worker = new Thread(this::work);
        worker.start();
        return START_NOT_STICKY;
    }

    private void work() {
        try {
            JSONObject a = Account.load(this);
            byte[] key = Base64.decode(a.getString("private_key"), Base64.DEFAULT);
            byte[] server = Base64.decode(a.getString("server_public_key")
                    .replaceAll("-----[^-]+-----", ""), Base64.DEFAULT);
            try (ParcelFileDescriptor tun = new Builder()
                    .setSession("Usque Lite")
                    .setMtu(1280)
                    .addAddress(a.getString("ipv4"), 32)
                    .addAddress(a.getString("ipv6"), 128)
                    .addRoute("0.0.0.0", 0)
                    .addRoute("::", 0)
                    .addDnsServer("1.1.1.1")
                    .addDnsServer("1.0.0.1")
                    .addDisallowedApplication(getPackageName())
                    .establish()) {
                while (running) {
                    error = tunnel(tun.getFd(), key, server, a.getString("endpoint_v4"));
                    if (running) Thread.sleep(3000);
                }
            }
        } catch (Exception e) {
            error = String.valueOf(e.getMessage());
        }
    }

    private void shutdown() {
        running = false;
        halt();
        if (worker != null) worker.interrupt();
    }

    @Override public void onRevoke() {
        shutdown();
        stopSelf();
    }
}
