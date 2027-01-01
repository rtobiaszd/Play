package com.rtzd.dnsentinela;

import android.Manifest;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothManager;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanSettings;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelUuid;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.wifi.ScanResult;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.telephony.TelephonyManager;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Painel de conectividade + scanner sem Wi-Fi (v0.4.0).
 *
 * O que a plataforma permite, sem fingir alcance que não existe:
 *  - Wi-Fi ligado/desligado, rede atual (SSID/IP/gateway quando permitido);
 *  - redes Wi-Fi VISÍVEIS ao redor (scan passivo do sistema), mesmo sem
 *    estar conectado a nenhuma — com segurança (aberta/WEP/WPA2/WPA3),
 *    canal e sinal. Exige permissão de localização no Android;
 *  - rede móvel: transporte ativo, operadora e geração (3G/4G/5G) quando
 *    a permissão de telefone é concedida;
 *  - Bluetooth ligado/desligado e dispositivos pareados (com permissão).
 *
 * Modo promíscuo/monitor: o Android comum NÃO expõe captura promíscua
 * para apps sem root e sem hardware/driver compatível. Este módulo não
 * finge captura: a UI mostra o limite e usa as alternativas permitidas
 * (redes visíveis, dispositivos da rede atual, Bluetooth pareado).
 * Nenhum tráfego de terceiros é interceptado ou lido.
 */
public class Connectivity {

    public static class Snapshot {
        public boolean wifiOn;
        public boolean wifiConnected;
        public String ssid;          // pode ser null/sem permissão
        public String selfIp;
        public String gatewayIp;
        public int linkSpeedMbps = -1;
        public int frequencyMhz = -1;
        public int rssiDbm = Integer.MIN_VALUE;
        public boolean mobileActive;
        public String mobileOperator;
        public String mobileGeneration; // "5G", "4G (LTE)", ... ou null
        public boolean bluetoothAvailable;
        public boolean bluetoothOn;
        public final List<String> bondedDevices = new ArrayList<>();
        public boolean bondedNeedsPermission;
        public boolean locationGranted;
        public boolean phoneGranted;
    }

    public static class VisibleNetwork {
        public String ssid;
        public String bssid;
        public int levelDbm;
        public int frequencyMhz;
        public String security;   // Aberta, WEP, WPA2, WPA3, WPA2/WPA3...
        public boolean risky;     // aberta ou WEP
    }

    /** Dispositivo BLE visto em anúncio público (scan passivo, sem conectar). */
    public static class BleDevice {
        public String name;       // pode ser null (anúncio sem nome)
        public String address;    // MAC (pode ser aleatório/rotativo no BLE)
        public int rssiDbm;
        public boolean connectable;
        public boolean bonded;
        public int serviceCount;  // UUIDs de serviço anunciados
    }

    public interface BleCallback {
        void onResult(List<BleDevice> devices, String error);
    }

    public static boolean hasPermission(Context ctx, String perm) {
        return ctx.checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED;
    }

    /** Permissões runtime que destravam partes do painel (todas opcionais). */
    public static String[] runtimePermissions() {
        List<String> p = new ArrayList<>();
        p.add(Manifest.permission.ACCESS_FINE_LOCATION);
        p.add(Manifest.permission.READ_PHONE_STATE);
        if (Build.VERSION.SDK_INT >= 31) {
            p.add(Manifest.permission.BLUETOOTH_CONNECT);
            p.add(Manifest.permission.BLUETOOTH_SCAN);
        }
        return p.toArray(new String[0]);
    }

    public static Snapshot snapshot(Context ctx) {
        Snapshot s = new Snapshot();
        s.locationGranted = hasPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION);
        s.phoneGranted = hasPermission(ctx, Manifest.permission.READ_PHONE_STATE);
        try {
            WifiManager wm = (WifiManager) ctx.getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE);
            if (wm != null) {
                s.wifiOn = wm.isWifiEnabled();
                WifiInfo info = wm.getConnectionInfo();
                if (info != null && info.getIpAddress() != 0) {
                    s.wifiConnected = true;
                    String ssid = info.getSSID();
                    if (ssid != null && !ssid.equals("<unknown ssid>"))
                        s.ssid = ssid.replace("\"", "");
                    s.selfIp = intToIp(info.getIpAddress());
                    if (wm.getDhcpInfo() != null && wm.getDhcpInfo().gateway != 0)
                        s.gatewayIp = intToIp(wm.getDhcpInfo().gateway);
                    s.linkSpeedMbps = info.getLinkSpeed();
                    s.frequencyMhz = info.getFrequency();
                    s.rssiDbm = info.getRssi();
                }
            }
        } catch (Exception ignored) {}

        try {
            ConnectivityManager cm = (ConnectivityManager)
                    ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm != null) {
                Network active = cm.getActiveNetwork();
                NetworkCapabilities caps = active == null ? null
                        : cm.getNetworkCapabilities(active);
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR))
                    s.mobileActive = true;
            }
            TelephonyManager tm = (TelephonyManager)
                    ctx.getSystemService(Context.TELEPHONY_SERVICE);
            if (tm != null) {
                String op = tm.getNetworkOperatorName();
                if (op == null || op.isEmpty()) op = tm.getSimOperatorName();
                if (op != null && !op.isEmpty()) s.mobileOperator = op;
                if (s.phoneGranted) {
                    try { s.mobileGeneration = mobileGeneration(tm.getDataNetworkType()); }
                    catch (SecurityException ignored) {}
                }
            }
        } catch (Exception ignored) {}

        try {
            BluetoothManager bm = (BluetoothManager)
                    ctx.getSystemService(Context.BLUETOOTH_SERVICE);
            BluetoothAdapter adapter = bm == null ? null : bm.getAdapter();
            if (adapter != null) {
                s.bluetoothAvailable = true;
                s.bluetoothOn = adapter.isEnabled();
                boolean btPerm = Build.VERSION.SDK_INT < 31
                        || hasPermission(ctx, Manifest.permission.BLUETOOTH_CONNECT);
                if (!btPerm) {
                    s.bondedNeedsPermission = true;
                } else if (s.bluetoothOn) {
                    Set<BluetoothDevice> bonded = adapter.getBondedDevices();
                    if (bonded != null) for (BluetoothDevice d : bonded) {
                        String name = null;
                        try { name = d.getName(); } catch (SecurityException ignored) {}
                        String vendor = MacVendor.vendorOf(d.getAddress());
                        s.bondedDevices.add((name == null || name.isEmpty()
                                ? "Dispositivo Bluetooth" : name)
                                + (vendor == null ? "" : " (" + vendor + ")"));
                    }
                    Collections.sort(s.bondedDevices);
                }
            }
        } catch (SecurityException e) {
            s.bondedNeedsPermission = true;
        } catch (Exception ignored) {}
        return s;
    }

    /**
     * Redes Wi-Fi visíveis (scan do sistema). Funciona sem estar conectado.
     * Retorna lista vazia se Wi-Fi desligado/sem permissão de localização;
     * o chamador explica o motivo usando o Snapshot.
     */
    public static List<VisibleNetwork> visibleWifiNetworks(Context ctx) {
        List<VisibleNetwork> out = new ArrayList<>();
        try {
            WifiManager wm = (WifiManager) ctx.getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE);
            if (wm == null || !wm.isWifiEnabled()) return out;
            try { wm.startScan(); } catch (Exception ignored) {} // pode ser limitado pelo sistema
            List<ScanResult> results = wm.getScanResults();
            if (results == null) return out;
            for (ScanResult r : results) {
                VisibleNetwork n = new VisibleNetwork();
                n.ssid = (r.SSID == null || r.SSID.isEmpty()) ? "(rede oculta)" : r.SSID;
                n.bssid = r.BSSID;
                n.levelDbm = r.level;
                n.frequencyMhz = r.frequency;
                n.security = securityLabel(r.capabilities);
                n.risky = n.security.equals("Aberta") || n.security.equals("WEP");
                out.add(n);
            }
            Collections.sort(out, new Comparator<VisibleNetwork>() {
                @Override public int compare(VisibleNetwork a, VisibleNetwork b) {
                    return b.levelDbm - a.levelDbm;
                }
            });
        } catch (SecurityException ignored) {
            // sem localização: lista vazia, UI explica
        } catch (Exception ignored) {}
        return out;
    }

    /**
     * Scan BLE passivo por alguns segundos: só escuta anúncios públicos,
     * nunca conecta, pareia ou lê dados do dispositivo. Deduplica por
     * endereço mantendo o sinal mais forte. Erro explicado em pt-BR.
     */
    public static void scanBle(Context ctx, int durationMs, BleCallback cb) {
        try {
            BluetoothManager bm = (BluetoothManager)
                    ctx.getSystemService(Context.BLUETOOTH_SERVICE);
            BluetoothAdapter adapter = bm == null ? null : bm.getAdapter();
            if (adapter == null) { cb.onResult(null, "Bluetooth indisponível neste aparelho."); return; }
            if (!adapter.isEnabled()) { cb.onResult(null, "Bluetooth desligado: ligue para procurar dispositivos BLE ao redor."); return; }
            if (Build.VERSION.SDK_INT >= 31
                    && !hasPermission(ctx, Manifest.permission.BLUETOOTH_SCAN)) {
                cb.onResult(null, "O Android exige a permissão de procura Bluetooth (BLUETOOTH_SCAN). Permita e toque de novo.");
                return;
            }
            if (Build.VERSION.SDK_INT < 31
                    && !hasPermission(ctx, Manifest.permission.ACCESS_FINE_LOCATION)) {
                cb.onResult(null, "Neste Android, procurar BLE exige permissão de localização. Permita e toque de novo.");
                return;
            }
            BluetoothLeScanner scanner = adapter.getBluetoothLeScanner();
            if (scanner == null) { cb.onResult(null, "Scanner BLE indisponível agora."); return; }
            final Map<String, BleDevice> found = new LinkedHashMap<>();
            final Handler handler = new Handler(Looper.getMainLooper());
            final boolean[] done = {false};
            ScanCallback callback = new ScanCallback() {
                @Override public void onScanResult(int type, android.bluetooth.le.ScanResult r) {
                    try {
                        BluetoothDevice d = r.getDevice();
                        String addr = d.getAddress();
                        BleDevice prev = found.get(addr);
                        if (prev != null && prev.rssiDbm >= r.getRssi()) return;
                        BleDevice b = new BleDevice();
                        b.address = addr;
                        b.rssiDbm = r.getRssi();
                        b.connectable = Build.VERSION.SDK_INT < 26 || r.isConnectable();
                        try { b.bonded = d.getBondState() == BluetoothDevice.BOND_BONDED; }
                        catch (SecurityException ignored) {}
                        if (r.getScanRecord() != null) {
                            b.name = r.getScanRecord().getDeviceName();
                            List<ParcelUuid> uuids = r.getScanRecord().getServiceUuids();
                            b.serviceCount = uuids == null ? 0 : uuids.size();
                        }
                        if (b.name == null || b.name.isEmpty()) {
                            try { b.name = d.getName(); } catch (SecurityException ignored) {}
                        }
                        found.put(addr, b);
                    } catch (Exception ignored) {}
                }
                @Override public void onScanFailed(int errorCode) {
                    if (done[0]) return; done[0] = true;
                    cb.onResult(null, "Scan BLE falhou (código " + errorCode
                            + "). O Android limita scans frequentes; aguarde e tente de novo.");
                }
            };
            ScanSettings settings = new ScanSettings.Builder()
                    .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY).build();
            scanner.startScan(null, settings, callback);
            handler.postDelayed(() -> {
                if (done[0]) return; done[0] = true;
                try { scanner.stopScan(callback); } catch (Exception ignored) {}
                List<BleDevice> out = new ArrayList<>(found.values());
                Collections.sort(out, (a, b) -> b.rssiDbm - a.rssiDbm);
                cb.onResult(out, null);
            }, Math.max(2000, Math.min(durationMs, 15000)));
        } catch (SecurityException e) {
            cb.onResult(null, "Permissão Bluetooth negada para o scan BLE.");
        } catch (Exception e) {
            cb.onResult(null, "Não foi possível iniciar o scan BLE.");
        }
    }

    /** Leitura de risco do anúncio BLE (puro/testável, sem conectar). */
    public static String bleRiskLabel(BleDevice b) {
        if (b.bonded) return "pareado com este aparelho";
        if (b.connectable && (b.name == null || b.name.isEmpty()))
            return "⚠️ conectável e sem nome: confira se é seu; dispositivo desconhecido aceitando conexão merece atenção";
        if (b.connectable)
            return "conectável e não pareado: só pareie se reconhecer o aparelho";
        return "só anuncia (não conectável neste anúncio)";
    }

    public static String bleSignalLabel(int rssiDbm) {
        if (rssiDbm >= -60) return "perto";
        if (rssiDbm >= -80) return "médio";
        return "longe/fraco";
    }

    // ------------------------------------------------------------ puros/testáveis
    /** Classifica a segurança a partir das capabilities do ScanResult. */
    public static String securityLabel(String capabilities) {
        if (capabilities == null) return "Desconhecida";
        String c = capabilities.toUpperCase(Locale.ROOT);
        boolean wpa3 = c.contains("SAE") || c.contains("WPA3");
        boolean wpa2 = c.contains("WPA2") || c.contains("RSN");
        boolean wpa = c.contains("WPA");
        boolean wep = c.contains("WEP");
        if (wpa3 && wpa2) return "WPA2/WPA3";
        if (wpa3) return "WPA3";
        if (wpa2) return "WPA2";
        if (wpa) return "WPA (antigo)";
        if (wep) return "WEP";
        return "Aberta";
    }

    /** Canal Wi-Fi a partir da frequência (MHz); -1 se desconhecido. */
    public static int channelFromFrequency(int mhz) {
        if (mhz >= 2412 && mhz <= 2472) return (mhz - 2407) / 5;
        if (mhz == 2484) return 14;
        if (mhz >= 5000 && mhz < 5900) return (mhz - 5000) / 5;
        if (mhz >= 5955 && mhz <= 7115) return (mhz - 5950) / 5; // 6 GHz (Wi-Fi 6E)
        return -1;
    }

    public static String bandLabel(int mhz) {
        if (mhz >= 2400 && mhz < 2500) return "2,4 GHz";
        if (mhz >= 5000 && mhz < 5900) return "5 GHz";
        if (mhz >= 5900) return "6 GHz";
        return "?";
    }

    /** Geração da rede móvel a partir de TelephonyManager.NETWORK_TYPE_*. */
    public static String mobileGeneration(int networkType) {
        switch (networkType) {
            case TelephonyManager.NETWORK_TYPE_NR: return "5G";
            case TelephonyManager.NETWORK_TYPE_LTE: return "4G (LTE)";
            case TelephonyManager.NETWORK_TYPE_HSPAP:
            case TelephonyManager.NETWORK_TYPE_HSPA:
            case TelephonyManager.NETWORK_TYPE_HSDPA:
            case TelephonyManager.NETWORK_TYPE_HSUPA:
            case TelephonyManager.NETWORK_TYPE_UMTS:
            case TelephonyManager.NETWORK_TYPE_EVDO_0:
            case TelephonyManager.NETWORK_TYPE_EVDO_A:
            case TelephonyManager.NETWORK_TYPE_EVDO_B:
            case TelephonyManager.NETWORK_TYPE_EHRPD:
                return "3G";
            case TelephonyManager.NETWORK_TYPE_GPRS:
            case TelephonyManager.NETWORK_TYPE_EDGE:
            case TelephonyManager.NETWORK_TYPE_CDMA:
            case TelephonyManager.NETWORK_TYPE_1xRTT:
            case TelephonyManager.NETWORK_TYPE_IDEN:
                return "2G";
            default: return null;
        }
    }

    private static String intToIp(int v) {
        return (v & 0xFF) + "." + ((v >> 8) & 0xFF) + "."
                + ((v >> 16) & 0xFF) + "." + ((v >> 24) & 0xFF);
    }
}
