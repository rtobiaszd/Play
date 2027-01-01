package com.rtzd.dnsentinela;

import java.util.Locale;

/**
 * CNAME pendurado / takeover de subdomínio — v0.40.0.
 *
 * Se www (ou o domínio) aponta por CNAME p/ um serviço hospedado
 * (GitHub Pages, Heroku, S3, Azure...) e esse alvo não resolve mais
 * (recurso apagado), outra pessoa pode reivindicar o mesmo nome no
 * serviço e passar a responder pelo subdomínio oficial — phishing e
 * cookies com domínio legítimo. A sonda é só consulta DNS pública do
 * alvo já publicado no CNAME: nenhum nome é reivindicado, nenhum
 * conteúdo é acessado. CNAME p/ alvo que resolve não é acusado.
 */
public final class DanglingCname {

    // Sufixos de serviços onde o nome do tenant é reivindicável por
    // quem criar o recurso primeiro (lista conservadora, conhecida).
    private static final String[][] SERVICES = {
        {"github.io", "GitHub Pages"},
        {"herokuapp.com", "Heroku"},
        {"s3.amazonaws.com", "Amazon S3"},
        {"azurewebsites.net", "Azure App Service"},
        {"cloudapp.net", "Azure Cloud Services"},
        {"netlify.app", "Netlify"},
        {"vercel.app", "Vercel"},
        {"gitlab.io", "GitLab Pages"},
        {"bitbucket.io", "Bitbucket Pages"},
        {"surge.sh", "Surge"},
        {"pantheonsite.io", "Pantheon"},
        {"wordpress.com", "WordPress.com"},
        {"ghost.io", "Ghost(Pro)"},
        {"tumblr.com", "Tumblr"},
        {"myshopify.com", "Shopify"},
        {"webflow.io", "Webflow"},
        {"readme.io", "ReadMe"},
        {"zendesk.com", "Zendesk"},
        {"freshdesk.com", "Freshdesk"},
    };

    public static final class Result {
        public boolean present;
        public String target;
        public String service;   // null = serviço não reconhecido
        public boolean dangling; // alvo não resolve (NXDOMAIN/sem A/AAAA)
        public boolean severe;   // pendurado + serviço reivindicável
        public boolean weak() { return dangling; }
    }

    private DanglingCname() { }

    public static String normalize(String raw) {
        if (raw == null) return null;
        String v = raw.trim().replace("\"", "").toLowerCase(Locale.ROOT);
        if (v.endsWith(".")) v = v.substring(0, v.length() - 1);
        return v.isEmpty() ? null : v;
    }

    /** Serviço reivindicável do alvo, ou null. Exige rótulo de tenant. */
    public static String serviceOf(String target) {
        String t = normalize(target);
        if (t == null) return null;
        for (String[] s : SERVICES) {
            if (t.endsWith("." + s[0])) return s[1];
        }
        return null;
    }

    /** targetResolves: null = não foi possível confirmar (não acusa). */
    public static Result evaluate(String target, Boolean targetResolves) {
        Result r = new Result();
        r.target = normalize(target);
        r.present = r.target != null;
        if (!r.present) return r;
        r.service = serviceOf(r.target);
        r.dangling = targetResolves != null && !targetResolves;
        r.severe = r.dangling && r.service != null;
        return r;
    }
}
