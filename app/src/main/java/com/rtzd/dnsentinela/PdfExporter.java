package com.rtzd.dnsentinela;

import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Typeface;
import android.graphics.pdf.PdfDocument;

import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * Exportação do relatório em PDF (produto/homologação: entregar o resultado
 * a quem cuida do sistema). Gera no aparelho, sem rede e sem dependência:
 * o usuário escolhe onde salvar pelo seletor de arquivos do Android
 * (ACTION_CREATE_DOCUMENT), então nenhuma permissão de armazenamento é pedida.
 * O conteúdo é exatamente o relatório já gerado — nada novo é coletado.
 */
public final class PdfExporter {

    static final int PAGE_W = 595;   // A4 em pontos (72 dpi)
    static final int PAGE_H = 842;
    static final int MARGIN = 42;
    static final int MAX_CHARS = 92; // cabe na largura útil na fonte do corpo

    private PdfExporter() {}

    /** Quebra linhas longas preservando indentação; lógica pura, testável. */
    static List<String> wrapLines(String text, int maxChars) {
        List<String> out = new ArrayList<>();
        if (text == null) return out;
        for (String raw : text.split("\n", -1)) {
            String line = raw.replace("\t", "  ");
            if (line.length() <= maxChars) { out.add(line); continue; }
            int indent = 0;
            while (indent < line.length() && line.charAt(indent) == ' ') indent++;
            String pad = " ".repeat(Math.min(indent + 2, 12));
            String rest = line;
            boolean first = true;
            while (rest.length() > maxChars) {
                int cut = rest.lastIndexOf(' ', maxChars);
                if (cut <= 0) cut = maxChars;
                out.add((first ? "" : pad) + rest.substring(0, cut).trim());
                rest = rest.substring(cut).trim();
                first = false;
            }
            if (!rest.isEmpty()) out.add(pad + rest);
        }
        return out;
    }

    /** Escreve o relatório como PDF A4 paginado, com rodapé de página. */
    public static void writePdf(String report, OutputStream out) throws IOException {
        PdfDocument doc = new PdfDocument();
        Paint title = new Paint();
        title.setColor(Color.rgb(11, 18, 32));
        title.setTextSize(17f);
        title.setTypeface(Typeface.create(Typeface.SANS_SERIF, Typeface.BOLD));
        Paint heading = new Paint(title);
        heading.setTextSize(13f);
        Paint body = new Paint();
        body.setColor(Color.rgb(30, 41, 59));
        body.setTextSize(9.5f);
        body.setTypeface(Typeface.MONOSPACE);
        Paint footer = new Paint(body);
        footer.setTextSize(8f);
        footer.setColor(Color.rgb(100, 116, 139));

        List<String> lines = wrapLines(report, MAX_CHARS);
        int pageNo = 0;
        int i = 0;
        while (i < lines.size() || pageNo == 0) {
            pageNo++;
            PdfDocument.Page page = doc.startPage(
                    new PdfDocument.PageInfo.Builder(PAGE_W, PAGE_H, pageNo).create());
            Canvas c = page.getCanvas();
            float y = MARGIN + 14;
            if (pageNo == 1) {
                c.drawText("DNSentinela IA — Relatório de auditoria autorizada",
                        MARGIN, y, title);
                y += 22;
                c.drawText("Uso autorizado apenas: sistemas próprios ou com "
                        + "autorização explícita registrada no escopo.", MARGIN, y, footer);
                y += 18;
            }
            while (i < lines.size() && y < PAGE_H - MARGIN - 12) {
                String line = lines.get(i++);
                if (line.startsWith("#")) {
                    y += 6;
                    c.drawText(line.replaceFirst("^#+\\s*", ""), MARGIN, y, heading);
                    y += 17;
                } else {
                    c.drawText(line, MARGIN, y, body);
                    y += 13;
                }
            }
            c.drawText("DNSentinela IA • página " + pageNo,
                    MARGIN, PAGE_H - MARGIN + 14, footer);
            doc.finishPage(page);
        }
        try {
            doc.writeTo(out);
            out.flush();
        } finally {
            doc.close();
        }
    }
}
