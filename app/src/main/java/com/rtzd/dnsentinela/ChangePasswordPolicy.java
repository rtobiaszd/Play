package com.rtzd.dnsentinela;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * /.well-known/change-password — v0.44.0.
 *
 * Gerenciadores de senha usam essa URL conhecida p/ levar o usuário
 * direto à troca de senha. Se ela redireciona p/ http://, p/ esquema
 * estranho, com token na query ou p/ domínio alheio, o momento mais
 * sensível (digitar a senha nova) acontece fora do seu controle.
 * A sonda é um GET sem seguir o redirecionamento e sem ler corpo:
 * nenhum formulário é acessado e nenhuma senha é tocada.
 */
public final class ChangePasswordPolicy {

    public static final class Result {
        public boolean present;
        public boolean severe;
        public String target = "";
        public final List<String> weaknesses = new ArrayList<>();
        public boolean weak() { return present && !weaknesses.isEmpty(); }
    }

    private ChangePasswordPolicy() { }

    public static Result evaluate(String domain, int status, String location) {
        Result r = new Result();
        if (domain == null) return r;
        String host = domain.trim().toLowerCase(Locale.ROOT);
        if (status >= 200 && status < 300) {
            r.present = true; // formulário servido direto na URL conhecida
            return r;
        }
        if (status < 300 || status >= 400 || location == null
                || location.trim().isEmpty()) return r;
        r.present = true;
        String loc = location.trim();
        String low = loc.toLowerCase(Locale.ROOT);
        r.target = mask(loc);
        if (low.startsWith("javascript:") || low.startsWith("data:")
                || low.startsWith("vbscript:")) {
            r.severe = true;
            r.weaknesses.add("redireciona p/ esquema executável ("
                    + low.substring(0, low.indexOf(':') + 1) + ")");
            return r;
        }
        URI uri;
        try {
            uri = new URI(loc);
        } catch (Exception e) {
            r.weaknesses.add("Location inválido (gerenciador não segue)");
            return r;
        }
        String scheme = uri.getScheme() == null ? ""
                : uri.getScheme().toLowerCase(Locale.ROOT);
        String targetHost = uri.getHost() == null ? ""
                : uri.getHost().toLowerCase(Locale.ROOT);
        String path = uri.getPath() == null ? "" : uri.getPath();
        String query = uri.getRawQuery() == null ? ""
                : uri.getRawQuery().toLowerCase(Locale.ROOT);
        if (scheme.equals("http")) {
            r.severe = true;
            r.weaknesses.add("redireciona p/ http:// (senha nova em texto puro)");
        }
        if (query.contains("token=") || query.contains("password=")
                || query.contains("senha=") || query.contains("secret=")) {
            r.severe = true;
            r.weaknesses.add("URL de destino com segredo na query (valor mascarado)");
        }
        boolean external = !targetHost.isEmpty()
                && !targetHost.equals(host)
                && !targetHost.endsWith("." + host)
                && !host.endsWith("." + targetHost);
        if (external && !scheme.equals("http"))
            r.weaknesses.add("redireciona p/ domínio externo (" + targetHost
                    + ") — confirme se é seu provedor de identidade");
        if ((targetHost.isEmpty() || targetHost.equals(host))
                && (path.equals("/") || path.equals("/.well-known/change-password")))
            r.weaknesses.add("redireciona p/ " + (path.isEmpty() ? "/" : path)
                    + " (não é página de troca de senha)");
        return r;
    }

    private static String mask(String loc) {
        return loc.replaceAll("(?i)(token|password|senha|secret)=[^&]*",
                "$1=<redacted>");
    }
}
