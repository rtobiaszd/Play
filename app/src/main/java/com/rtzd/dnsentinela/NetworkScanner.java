package com.rtzd.dnsentinela;

import android.content.Context;
import android.net.DhcpInfo;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Descoberta defensiva de dispositivos na rede local do próprio usuário.
 *
 * Limites rígidos (por desenho, não configuráveis):
 *  - só a sub-rede /24 privada do Wi-Fi atual (10/8, 172.16/12, 192.168/16);
 *  - se o Wi-Fi não estiver numa rede privada, o scan é recusado;
 *  - apenas conexões TCP curtas (connect) numa lista pequena de portas
 *    comuns, para saber o que está exposto — sem login, sem payload,
 *    sem exploração.
 */
public class NetworkScanner {

    public static final int[] COMMON_PORTS =
            {21, 22, 23, 53, 80, 443, 445, 554, 1883, 3389, 8080, 8443, 9100};

    public static class HostInfo {
        public String ip;
        public String hostname; // pode ser null
        public boolean isGateway;
        public boolean isSelf;
        public final List<Integer> openPorts = new ArrayList<>();
    }

    public static class LocalNet {
        public String selfIp;
        public String gatewayIp;
        public String subnetBase; // ex.: "192.168.1."
    }

    public interface Progress {
        void onProgress(int done, int total, String currentIp);
    }

    /** Lê IP/gateway do Wi-Fi. Retorna null se não houver Wi-Fi privado. */
    public LocalNet detectLocalNet(Context ctx) {
        try {
            WifiManager wm = (WifiManager) ctx.getApplicationContext()
                    .getSystemService(Context.WIFI_SERVICE);
            if (wm == null) return null;
            WifiInfo info = wm.getConnectionInfo();
            DhcpInfo dhcp = wm.getDhcpInfo();
            if (info == null || dhcp == null || info.getIpAddress() == 0) return null;
            LocalNet net = new LocalNet();
            net.selfIp = intToIp(info.getIpAddress());
            net.gatewayIp = dhcp.gateway != 0 ? intToIp(dhcp.gateway) : null;
            if (!isPrivateIp(net.selfIp)) return null; // recusa rede pública
            int lastDot = net.selfIp.lastIndexOf('.');
            net.subnetBase = net.selfIp.substring(0, lastDot + 1);
            return net;
        } catch (Exception e) {
            return null;
        }
    }

    public static boolean isPrivateIp(String ip) {
        if (ip == null) return false;
        String[] p = ip.split("\\.");
        if (p.length != 4) return false;
        try {
            int a = Integer.parseInt(p[0]);
            int b = Integer.parseInt(p[1]);
            if (a == 10) return true;
            if (a == 192 && b == 168) return true;
            if (a == 172 && b >= 16 && b <= 31) return true;
            return false;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static String intToIp(int v) {
        return (v & 0xFF) + "." + ((v >> 8) & 0xFF) + "."
                + ((v >> 16) & 0xFF) + "." + ((v >> 24) & 0xFF);
    }

    /**
     * Varre os 254 endereços do /24. Deve rodar fora da thread principal.
     * Concorrência limitada (24 threads) e timeouts curtos para não
     * sobrecarregar a rede nem a bateria.
     */
    public List<HostInfo> scan(LocalNet net, final Progress progress) {
        final List<HostInfo> found = Collections.synchronizedList(new ArrayList<HostInfo>());
        final AtomicInteger done = new AtomicInteger(0);
        ExecutorService pool = Executors.newFixedThreadPool(24);

        for (int i = 1; i <= 254; i++) {
            final String ip = net.subnetBase + i;
            pool.submit(new Runnable() {
                @Override public void run() {
                    try {
                        HostInfo host = probe(ip, net);
                        if (host != null) found.add(host);
                    } catch (Exception ignored) {
                        // host silencioso: segue a varredura
                    } finally {
                        int d = done.incrementAndGet();
                        if (progress != null) progress.onProgress(d, 254, ip);
                    }
                }
            });
        }
        pool.shutdown();
        try {
            pool.awaitTermination(3, TimeUnit.MINUTES);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        List<HostInfo> result = new ArrayList<>(found);
        Collections.sort(result, new Comparator<HostInfo>() {
            @Override public int compare(HostInfo a, HostInfo b) {
                return lastOctet(a.ip) - lastOctet(b.ip);
            }
        });
        return result;
    }

    private int lastOctet(String ip) {
        try { return Integer.parseInt(ip.substring(ip.lastIndexOf('.') + 1)); }
        catch (Exception e) { return 0; }
    }

    private HostInfo probe(String ip, LocalNet net) throws Exception {
        InetAddress addr = InetAddress.getByName(ip);
        boolean reachable = false;
        try { reachable = addr.isReachable(400); } catch (Exception ignored) {}

        List<Integer> open = new ArrayList<>();
        for (int port : COMMON_PORTS) {
            Socket s = new Socket();
            try {
                s.connect(new InetSocketAddress(addr, port), 350);
                open.add(port);
            } catch (Exception ignored) {
                // porta fechada/filtrada
            } finally {
                try { s.close(); } catch (Exception ignored) {}
            }
        }
        if (!reachable && open.isEmpty()) return null;

        HostInfo host = new HostInfo();
        host.ip = ip;
        host.openPorts.addAll(open);
        host.isSelf = ip.equals(net.selfIp);
        host.isGateway = ip.equals(net.gatewayIp);
        try {
            String name = addr.getCanonicalHostName();
            if (name != null && !name.equals(ip)) host.hostname = name;
        } catch (Exception ignored) {}
        return host;
    }

    public static String portName(int port) {
        switch (port) {
            case 21: return "FTP";
            case 22: return "SSH";
            case 23: return "Telnet";
            case 53: return "DNS";
            case 80: return "HTTP";
            case 443: return "HTTPS";
            case 445: return "SMB";
            case 554: return "RTSP (câmera)";
            case 1883: return "MQTT";
            case 3389: return "RDP";
            case 8080: return "HTTP alt";
            case 8443: return "HTTPS alt";
            case 9100: return "Impressora";
            default: return "porta " + port;
        }
    }
}
