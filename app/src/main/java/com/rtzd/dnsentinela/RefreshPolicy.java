package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Header Refresh — v0.53.0.
 *
 * Refresh manda o navegador sair da página sozinho depois de N
 * segundos, sem clique e sem passar pelo fluxo normal de redirect.
 * Apontando p/ http:// rebaixa a sessão; p/ domínio externo é
 * phishing com o domínio oficial na barra até o salto; com segredo
 * na query, vaza o segredo p/ logs e histórico. Refresh p/ a
 * própria página (recarregar) ou https no mesmo domínio é uso
 * legítimo. Só leitura do header já recebido: nenhum destino é
 * acessado e nenhum salto é seguido.
 */
public final class RefreshPolicy {

    public static final class Result {
        public boolean present;
        public boolean severe;
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return !weaknesses.isEmpty(); }
    }

    private RefreshPolicy() { }

    public static Result evaluate(String refresh, String domain) {
        Result r = new Result();
        if (refresh == null || refresh.trim().isEmpty()) return r;
        r.present = true;
        String value = refresh.trim();
        String lower = value.toLowerCase(Locale.ROOT);

        int semi = value.indexOf(';');
        String delayPart = (semi >= 0 ? value.substring(0, semi) : value).trim();
        double delay = -1;
        try {
            delay = Double.parseDouble(delayPart);
        } catch (NumberFormatException ignored) {
            // tratado abaixo como sintaxe inválida
        }
        String url = null;
        int urlIdx = lower.indexOf("url=");
        if (urlIdx >= 0) {
            url = value.substring(urlIdx + 4).trim();
            if (url.length() >= 2 && url.startsWith("\"") && url.endsWith("\"")) {
                url = url.substring(1, url.length() - 1).trim();
            }
            if (url.startsWith("'") && url.endsWith("'") && url.length() >= 2) {
                url = url.substring(1, url.length() - 1).trim();
            }
        }

        if (delay < 0) {
            r.weaknesses.add("Refresh sem tempo válido (\"" + delayPart
                    + "\"): o navegador ignora ou interpreta a seu modo e "
                    + "a configuração está pendurada");
            return r;
        }
        if (url == null || url.isEmpty()) {
            // Só recarrega a própria página: fato, sem achado.
            return r;
        }

        String urlLower = url.toLowerCase(Locale.ROOT);
        if (urlLower.startsWith("javascript:") || urlLower.startsWith("data:")
                || urlLower.startsWith("vbscript:")) {
            r.severe = true;
            r.weaknesses.add("Refresh aponta p/ esquema executável ("
                    + schemeOf(urlLower) + "): destino que nunca deveria "
                    + "sair de um header do servidor");
            return r;
        }
        if (hasSecret(urlLower)) {
            r.severe = true;
            r.weaknesses.add("Refresh leva segredo na query ("
                    + mask(url) + "): o valor fica em histórico, logs e "
                    + "Referer do destino");
        }

        String host = hostOf(urlLower);
        boolean external = host != null && domain != null
                && !host.equals(domain.toLowerCase(Locale.ROOT))
                && !host.endsWith("." + domain.toLowerCase(Locale.ROOT));
        if (urlLower.startsWith("http://")) {
            r.severe = true;
            r.weaknesses.add("Refresh salta p/ http:// (" + mask(url)
                    + ") depois de " + delayPart + "s: rebaixa a navegação "
                    + "p/ texto claro sem o visitante clicar em nada");
        } else if (external) {
            if (delay <= 1) r.severe = true;
            r.weaknesses.add("Refresh salta p/ domínio externo (" + host
                    + ") depois de " + delayPart + "s: o visitante vê o "
                    + "domínio oficial e cai em outro site sem clicar — "
                    + "confirme se é destino seu (IdP/pagamento) e não "
                    + "resíduo de migração");
        } else if (host == null && !url.startsWith("/")) {
            r.weaknesses.add("Refresh com destino relativo estranho (\""
                    + mask(url) + "\"): confira p/ onde o navegador "
                    + "realmente salta");
        }
        return r;
    }

    private static String schemeOf(String urlLower) {
        int colon = urlLower.indexOf(':');
        return colon > 0 ? urlLower.substring(0, colon + 1) : urlLower;
    }

    private static String hostOf(String urlLower) {
        int schemeEnd = urlLower.indexOf("://");
        if (schemeEnd < 0) return null;
        String rest = urlLower.substring(schemeEnd + 3);
        int slash = rest.indexOf('/');
        String host = slash >= 0 ? rest.substring(0, slash) : rest;
        int at = host.lastIndexOf('@');
        if (at >= 0) host = host.substring(at + 1);
        int colon = host.indexOf(':');
        if (colon >= 0) host = host.substring(0, colon);
        return host.isEmpty() ? null : host;
    }

    private static boolean hasSecret(String urlLower) {
        String[] keys = {"token=", "senha=", "password=", "secret=",
                "api_key=", "apikey=", "access_token="};
        for (String k : keys) if (urlLower.contains(k)) return true;
        return false;
    }

    private static String mask(String url) {
        return url.replaceAll("(?i)(token|senha|password|secret|api_?key"
                + "|access_token)=[^&\\s]*", "$1=<redacted>");
    }
}
