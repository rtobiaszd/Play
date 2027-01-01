package com.rtzd.dnsentinela;

import java.util.Locale;

/**
 * Redirecionamento aberto (open redirect) — v0.21.0.
 *
 * O agente pede a página inicial com um parâmetro de retorno comum
 * (next/url/returnUrl) apontando para um domínio de teste que não
 * existe (.example) e lê só o header Location, SEM seguir o redirect.
 * Se o servidor manda o visitante para o domínio de teste, qualquer
 * pessoa pode montar um link com o domínio oficial da empresa que
 * desemboca num site falso — phishing com endereço "confiável".
 *
 * Só confirma quando o Location aponta exatamente para o host de
 * teste: redirect relativo, para o próprio domínio ou para outro
 * destino fixo do site (www, login) não vira achado.
 */
public final class OpenRedirect {

    public static final String TEST_HOST = "origem-teste.dnsentinela.example";
    public static final String TEST_URL = "https://" + TEST_HOST + "/";
    /** Parâmetros de retorno mais comuns em login/fluxos web. */
    public static final String[] PARAMS = {"next", "url", "returnUrl"};

    private OpenRedirect() { }

    /** Host de um Location absoluto ou protocol-relative; null se relativo. */
    public static String hostOf(String location) {
        if (location == null) return null;
        String s = location.trim();
        int scheme = s.indexOf("://");
        String rest;
        if (scheme > 0) rest = s.substring(scheme + 3);
        else if (s.startsWith("//")) rest = s.substring(2);
        else return null; // caminho relativo: fica no próprio site
        int end = rest.length();
        for (char c : new char[]{'/', '?', '#'}) {
            int i = rest.indexOf(c);
            if (i >= 0 && i < end) end = i;
        }
        String hostPort = rest.substring(0, end);
        int at = hostPort.lastIndexOf('@');
        if (at >= 0) hostPort = hostPort.substring(at + 1);
        int colon = hostPort.indexOf(':');
        if (colon >= 0) hostPort = hostPort.substring(0, colon);
        hostPort = hostPort.trim().toLowerCase(Locale.ROOT);
        return hostPort.isEmpty() ? null : hostPort;
    }

    /** True só quando o Location leva exatamente ao host de teste. */
    public static boolean confirmed(String location) {
        return TEST_HOST.equals(hostOf(location));
    }
}
