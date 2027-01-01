package com.rtzd.dnsentinela;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Identificação de fabricante por MAC (OUI) — v0.15.0.
 *
 * Lógica pura e offline: os 3 primeiros bytes do MAC (OUI) indicam o
 * fabricante registrado. Usado onde o Android expõe MAC de verdade:
 * BSSID das redes Wi-Fi visíveis (o AP), Bluetooth pareado e BLE quando
 * o endereço não é aleatório. Na rede local (LAN) o Android não expõe
 * MAC dos dispositivos sem root — a UI continua dizendo isso.
 *
 * Honestidade: tabela embutida cobre fabricantes comuns de roteadores,
 * IoT e eletrônicos; fora dela, "fabricante desconhecido" — nunca chute.
 * Endereço localmente administrado (bit 0x02) = aleatório/rotativo
 * (privacidade), comum em BLE e celulares: OUI não identifica ninguém.
 */
public final class MacVendor {

    private MacVendor() {}

    private static final Map<String, String> OUI = new HashMap<>();
    static {
        // Roteadores / rede
        put("TP-Link", "50C7BF", "14CC20", "30B49E", "E894F6", "A842A1");
        put("Ubiquiti (UniFi)", "00156D", "0418D6", "24A43C", "788A20", "F09FC2", "802AA8");
        put("MikroTik", "000C42", "4C5E0C", "D4CA6D", "6C3B6B", "B869F4");
        put("Cisco", "00000C", "000142", "0017DF", "0022BD");
        put("NETGEAR", "00146C", "001B2F", "001E2A", "20E52A", "A42BB0");
        put("ASUS", "1C872C", "2C56DC", "50465D", "AC220B");
        put("D-Link", "001195", "0015E9", "14D64D", "1CAFF7");
        put("Huawei", "00E0FC", "286ED4", "48DB50", "7072CF");
        put("ZTE", "0015EB", "6CB71F");
        put("Aruba (HPE)", "000B86", "24DEC6", "94B40F");
        put("Ruckus", "002482", "C0C520");
        // IoT / placas
        put("Espressif (ESP32/ESP8266)", "240AC4", "30AEA4", "A4CF12", "84CCA8", "E09806");
        put("Raspberry Pi", "B827EB", "DCA632", "E45F01", "28CDC1");
        put("Philips Hue", "001788");
        put("Sonos", "000E58", "5CAAFD", "949F3E", "7828CA");
        put("Amazon (Echo/Fire)", "74C246", "FC65DE", "0C47C9");
        put("Google (Nest/Chromecast)", "001A11", "3C5AB4", "F4F5D8", "546009");
        // Celulares / computadores / áudio
        put("Apple", "000393", "F01898", "3C0754", "A4B197", "D4619D");
        put("Samsung", "001247", "5C3C27", "84255E", "C85B76");
        put("Xiaomi", "640980", "7811DC", "F8A45F", "28E31F");
        put("LG", "001C62", "A816B2", "E85B5B");
        put("Sony", "0013A9", "AC9B0A", "F0BF97");
        put("Intel", "001B21", "3CF862", "8C8D28", "A0C589");
        put("Dell", "001422", "18DBF2", "F8BC12");
        put("HP", "001B78", "3CD92B", "9457A5");
        put("Lenovo", "0021CC", "54EE75", "8C16F5");
        put("Microsoft", "00155D", "281878", "7C1E52");
        put("Bose", "0452C7", "2C41A1", "4C871D");
    }

    private static void put(String vendor, String... ouis) {
        for (String o : ouis) OUI.put(o, vendor);
    }

    /** Normaliza "aa:bb:cc:dd:ee:ff" / "AA-BB-..." p/ 12 hex maiúsculos; null se inválido. */
    public static String normalize(String mac) {
        if (mac == null) return null;
        String h = mac.replaceAll("[^0-9A-Fa-f]", "").toUpperCase(Locale.ROOT);
        return h.length() == 12 ? h : null;
    }

    /** Endereço aleatório/rotativo (localmente administrado) — OUI não vale. */
    public static boolean isRandomized(String mac) {
        String h = normalize(mac);
        if (h == null) return false;
        int first = Integer.parseInt(h.substring(0, 2), 16);
        return (first & 0x02) != 0;
    }

    /** Fabricante provável pelo OUI, ou null (desconhecido/aleatório/inválido). */
    public static String vendorOf(String mac) {
        String h = normalize(mac);
        if (h == null || isRandomized(mac)) return null;
        return OUI.get(h.substring(0, 6));
    }

    /**
     * Rótulo pronto p/ UI: fabricante provável, endereço aleatório ou
     * desconhecido — sempre deixando claro o limite da identificação.
     */
    public static String label(String mac) {
        String h = normalize(mac);
        if (h == null) return "MAC não disponível";
        if (isRandomized(mac))
            return "endereço aleatório/rotativo (privacidade) — fabricante não identificável";
        String v = OUI.get(h.substring(0, 6));
        return v != null ? "fabricante provável: " + v
                : "fabricante desconhecido (OUI " + h.substring(0, 6) + " fora da tabela embutida)";
    }
}
