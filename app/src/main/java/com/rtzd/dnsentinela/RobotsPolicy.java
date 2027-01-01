package com.rtzd.dnsentinela;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * robots.txt como mapa p/ atacante — v0.41.0.
 *
 * O robots.txt é público por desenho e NÃO é controle de acesso: ele
 * só pede p/ buscadores não indexarem. Quando o Disallow lista rotas
 * sensíveis (backup, config, staging, interno, .env, dump...), o dono
 * entrega de graça o mapa das portas que queria esconder — atacante
 * lê o arquivo primeiro e vai direto nelas. A sonda é um GET no
 * arquivo público; nenhuma rota listada é acessada por esta checagem.
 * Disallow comum (carrinho, busca, /wp-admin/ do WordPress) não é
 * acusado: só caminho que cheira a segredo/infraestrutura entra.
 */
public final class RobotsPolicy {

    // Trechos que indicam rota sensível/infra quando aparecem num
    // Disallow. Comparação por segmento (entre / . - _ ? = &), p/
    // "/administracao-publica/" não virar falso positivo por substring.
    private static final String[] SENSITIVE = {
        "backup", "backups", "config", "configs", "private", "privado",
        "internal", "interno", "staging", "homologacao", "dump", "sql",
        "database", "db", "secret", "secrets", "segredo", "credential",
        "credentials", "phpinfo", "debug", "console", "shell", "upload",
        "uploads-private", "arquivos-internos", "restrito", "restrita",
    };
    private static final String[] SEVERE_MARKERS = {
        ".env", ".git", ".svn", ".aws", "wp-config", "id_rsa",
        "token=", "password=", "senha=", "api_key=", "apikey=",
    };

    public static final class Result {
        public boolean present;      // corpo parece robots.txt de verdade
        public int disallowCount;
        public final List<String> sensitivePaths = new ArrayList<>();
        public boolean severe;       // segredo/arquivo sensível no mapa
        public boolean weak() { return !sensitivePaths.isEmpty(); }
    }

    private RobotsPolicy() { }

    public static Result evaluate(String body) {
        Result r = new Result();
        if (body == null) return r;
        String lower = body.toLowerCase(Locale.ROOT);
        // Catch-all/SPA devolve HTML com 200 p/ /robots.txt: sem uma
        // diretiva reconhecível, não é robots.txt — inconclusivo.
        if (!lower.contains("user-agent:") && !lower.contains("disallow:")
                && !lower.contains("allow:") && !lower.contains("sitemap:"))
            return r;
        r.present = true;
        for (String rawLine : body.split("\\R")) {
            String line = rawLine.trim();
            int hash = line.indexOf('#');
            if (hash >= 0) line = line.substring(0, hash).trim();
            String ll = line.toLowerCase(Locale.ROOT);
            if (!ll.startsWith("disallow:")) continue;
            String path = line.substring("disallow:".length()).trim();
            if (path.isEmpty() || path.equals("/")) continue;
            r.disallowCount++;
            if (isSensitive(path) && r.sensitivePaths.size() < 8
                    && !r.sensitivePaths.contains(path))
                r.sensitivePaths.add(path);
            for (String m : SEVERE_MARKERS)
                if (path.toLowerCase(Locale.ROOT).contains(m)) r.severe = true;
        }
        if (!r.weak()) r.severe = false;
        return r;
    }

    static boolean isSensitive(String path) {
        String p = path.toLowerCase(Locale.ROOT);
        for (String m : SEVERE_MARKERS) if (p.contains(m)) return true;
        for (String seg : p.split("[/?&=._\\-]+")) {
            for (String s : SENSITIVE) if (seg.equals(s)) return true;
        }
        return false;
    }
}
