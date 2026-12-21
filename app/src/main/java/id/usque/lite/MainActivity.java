package id.usque.lite;

import android.app.Activity;
import android.content.Intent;
import android.net.VpnService;
import android.os.Bundle;
import android.widget.*;
import java.util.concurrent.Callable;

public class MainActivity extends Activity {
    private LinearLayout box;
    private TextView out;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        ScrollView scroll = new ScrollView(this);
        scroll.setFitsSystemWindows(true);
        box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(40, 40, 40, 40);
        scroll.addView(box);
        out = new TextView(this);
        out.setTextIsSelectable(true);

        button("Daftar akun WARP", () -> {
            if (Account.load(this) == null) Account.register(this);
            return "Akun siap";
        });
        EditText key = new EditText(this);
        key.setHint("License key WARP+ (opsional)");
        box.addView(key);
        button("Pasang license", () -> {
            Account.license(this, key.getText().toString().trim());
            return "License terpasang";
        });
        tap("SAMBUNGKAN", () -> {
            if (Account.load(this) == null) { out.setText("Daftar akun dulu"); return; }
            Intent ask = VpnService.prepare(this);
            if (ask != null) startActivityForResult(ask, 1);
            else onActivityResult(1, RESULT_OK, null);
        });
        tap("PUTUSKAN", () -> {
            startService(new Intent(this, TunnelService.class).setAction("stop"));
            out.setText("Diputus");
        });
        tap("Cek status", () -> out.setText(TunnelService.connected()
                ? "TERSAMBUNG" : "Belum tersambung\n" + TunnelService.error));

        box.addView(out);
        setContentView(scroll);
        out.setText(Account.load(this) == null ? "Belum ada akun" : "Akun tersimpan");
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        if (request == 1 && result == RESULT_OK) {
            startService(new Intent(this, TunnelService.class));
            out.setText("Menghubungkan… tekan Cek status");
        }
    }

    private Button tap(String label, Runnable action) {
        Button b = new Button(this);
        b.setText(label);
        b.setOnClickListener(v -> action.run());
        box.addView(b);
        return b;
    }

    private void button(String label, Callable<String> work) {
        Button[] b = new Button[1];
        b[0] = tap(label, () -> {
            b[0].setEnabled(false);
            out.setText("Memproses…");
            new Thread(() -> {
                String result;
                try { result = work.call(); }
                catch (Exception e) { result = "Gagal: " + e.getMessage(); }
                String shown = result;
                runOnUiThread(() -> { out.setText(shown); b[0].setEnabled(true); });
            }).start();
        });
    }
}
