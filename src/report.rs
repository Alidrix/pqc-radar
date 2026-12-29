//! Rapports HTML autonomes (impression PDF depuis le navigateur). Toute valeur issue du réseau
//! est échappée.

use crate::assess::{advise, summary, Priority};
use crate::inventory::Service;
use crate::model::{Protocol, Verdict};
use std::fmt::Write;

pub fn escape(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '<' => "&lt;".into(),
            '>' => "&gt;".into(),
            '&' => "&amp;".into(),
            '"' => "&quot;".into(),
            '\'' => "&#39;".into(),
            c => c.to_string(),
        })
        .collect()
}

/// Date UTC `AAAA-MM-JJTHH:MM:SSZ` à partir d'un horodatage Unix.
pub fn iso8601(ts: u64) -> String {
    let (days, secs) = (ts / 86_400, ts % 86_400);
    // Algorithme « civil_from_days » (Howard Hinnant).
    let z = days as i64 + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

const CSS: &str = "*{box-sizing:border-box;margin:0;padding:0}body{font-family:Inter,Arial,sans-serif;color:#14215c;max-width:920px;margin:auto;background:#fff;line-height:1.5;font-size:13px}
header{background:#14215c;color:#fff;padding:24px 30px}header h1{font-size:22px}main{padding:20px 30px}
h2{font-size:14px;text-transform:uppercase;margin:22px 0 8px}table{width:100%;border-collapse:collapse;font-size:12px}
th{background:#14215c;color:#fff;text-align:left;padding:6px 8px}td{padding:6px 8px;border-bottom:1px solid #e3e7f2;vertical-align:top;overflow-wrap:break-word}th:first-child{width:17%}td:first-child{overflow-wrap:anywhere}
.k{display:inline-block;border:1.5px solid #d5daea;border-radius:8px;padding:10px 16px;margin:0 8px 8px 0}.k b{display:block;font-size:26px}
.t{font-weight:700}.haute{color:#c5221f}.moyenne{color:#a85b00}.ok{color:#1b7f2e}.verifier{color:#5f6b8a}
footer{padding:14px 30px;font-size:11px;border-top:1px solid #d5daea;margin-top:24px}@media print{header,th{-webkit-print-color-adjust:exact;print-color-adjust:exact}tr{break-inside:avoid}}";

fn page(title: &str, subtitle: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"fr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>PQC Radar — {title}</title><style>{CSS}</style></head><body><header><div>PQC RADAR</div><h1>{title}</h1><div>{subtitle}</div></header><main>{body}</main><footer>Mesure limitée au trafic observé. L'authentification (certificats) n'est évaluée que par la sonde active. Aide à la conformité : ne vaut ni audit ni certification.</footer></body></html>"
    )
}

fn label(s: &Service) -> String {
    if s.protocol == Protocol::Dns {
        return format!("Résolveur DNS <small>{}:{}</small>", s.server, s.port);
    }
    let name = s
        .name
        .as_deref()
        .map(|n| format!("{}<br>", escape(n)))
        .unwrap_or_default();
    format!("{name}<small>{}:{}</small>", s.server, s.port)
}

fn priority_class(p: Priority) -> &'static str {
    match p {
        Priority::Haute => "haute",
        Priority::Moyenne => "moyenne",
        Priority::Ok => "ok",
        Priority::Verifier => "verifier",
    }
}

fn kpis(services: &[Service]) -> String {
    let s = summary(services);
    let index = s.index.map_or("—".into(), |i| i.to_string());
    [
        ("Indice d'exposition (100 = pire)", index),
        ("Services observés", s.services.to_string()),
        ("Protégés (post-quantique)", s.quantum_safe.to_string()),
        ("Classiques", s.classic.to_string()),
        ("Obsolètes ou en clair", (s.obsolete + s.clear).to_string()),
        ("Régressions", s.regressions.to_string()),
    ]
    .iter()
    .map(|(t, v)| format!("<div class=\"k\">{t}<b>{v}</b></div>"))
    .collect()
}

/// Synthèse pour la direction : chiffres, phrases simples, cinq décisions.
pub fn direction(services: &[Service], now: u64) -> String {
    let s = summary(services);
    let mut body = kpis(services);
    let exposed = s.services - s.quantum_safe;
    let sentence = if s.services == 0 {
        "Aucun service n'a encore été observé : ce rapport ne permet aucune conclusion.".to_string()
    } else if exposed == 0 {
        format!(
            "Les {} service(s) observés protègent leur échange de clés contre un futur ordinateur quantique. Les certificats restent à traiter, et un service non observé n'est pas couvert.",
            s.services
        )
    } else {
        format!(
            "{exposed} service(s) sur {} ne sont pas protégés contre un futur ordinateur quantique ou sont lisibles dès aujourd'hui. Un attaquant qui enregistre le trafic classique pourrait le déchiffrer plus tard. {} service(s) sont obsolètes ou en clair et à traiter sans attendre.{}",
            s.services,
            s.obsolete + s.clear,
            // Non vérifié n'est pas la même chose que vulnérable : le dire.
            if s.unknown > 0 {
                format!(" {} n'ont pas pu être vérifiés.", s.unknown)
            } else {
                String::new()
            }
        )
    };
    let _ = write!(body, "<h2>L'essentiel</h2><p>{sentence}</p><h2>Décisions prioritaires</h2><table><tr><th>Service</th><th>Constat</th><th>Action</th></tr>");
    for service in services
        .iter()
        .filter(|s| !s.verdict.is_quantum_safe())
        .take(5)
    {
        let a = advise(service.protocol, service.verdict, service.blocker);
        let _ = write!(
            body,
            "<tr><td>{}</td><td class=\"t {}\">{} · {}</td><td>{}</td></tr>",
            label(service),
            priority_class(a.priority),
            service.protocol.label(),
            service.verdict.label(),
            a.action
        );
    }
    body.push_str("</table>");
    // Ne jamais laisser croire que la liste est complète.
    let rest = exposed.saturating_sub(5);
    if rest > 0 {
        let _ = write!(
            body,
            "<p>Et {rest} autre(s) service(s) à traiter : voir l'annexe technique.</p>"
        );
    }
    page(
        "Synthèse pour la direction",
        &format!("Établie le {}", &iso8601(now)[..10]),
        &body,
    )
}

/// Inventaire complet et correspondance avec l'article 21.2 de la directive NIS 2.
pub fn technical(services: &[Service], now: u64) -> String {
    let mut body = kpis(services);
    body.push_str("<h2>Inventaire</h2><table><tr><th>Service</th><th>Protocole</th><th>Échange de clés</th><th>Verdict</th><th>Connexions / clients</th><th>Action</th></tr>");
    for s in services {
        let a = advise(s.protocol, s.verdict, s.blocker);
        let mut detail = String::new();
        if !s.samples.is_empty() {
            let _ = write!(
                detail,
                "<br><small>Noms vus : {}</small>",
                escape(&s.samples.join(", "))
            );
        }
        if s.regressions > 0 {
            let _ = write!(
                detail,
                "<br><small class=\"haute\">Régressions : {}</small>",
                s.regressions
            );
        }
        let _ = write!(
            body,
            "<tr><td>{}{detail}</td><td>{} {}</td><td>{}</td><td class=\"t {}\">{}</td><td>{} / {}</td><td>{}</td></tr>",
            label(s),
            s.protocol.label(),
            escape(s.version.as_deref().unwrap_or("")),
            escape(s.kex.as_deref().unwrap_or("—")),
            priority_class(a.priority),
            s.verdict.label(),
            s.count,
            s.clients,
            a.action
        );
    }
    body.push_str("</table><h2>Correspondance NIS 2 (article 21.2)</h2><table><tr><th>Point</th><th>Thème</th><th>Élément fourni</th></tr>");
    for (point, theme, item) in [
        (
            "d",
            "Chaîne d'approvisionnement",
            "À compléter : sonder les services publics des fournisseurs. Seules les sondes lancées depuis la console rejoignent cet inventaire",
        ),
        (
            "f",
            "Évaluation de l'efficacité",
            "Indice d'exposition et régressions, à suivre dans le temps",
        ),
        (
            "h",
            "Cryptographie",
            "Inventaire des échanges de clés et export CBOM CycloneDX 1.6",
        ),
        (
            "i",
            "Gestion des actifs",
            "Liste des services observés sur le réseau",
        ),
    ] {
        let _ = write!(
            body,
            "<tr><td>21.2 {point}</td><td>{theme}</td><td>{item}</td></tr>"
        );
    }
    let weights: Vec<String> = [
        Verdict::Clear,
        Verdict::Obsolete,
        Verdict::Classic,
        Verdict::Unknown,
        Verdict::Hybrid,
    ]
    .iter()
    .map(|v| format!("{} = {}", v.label(), v.weight()))
    .collect();
    let _ = write!(
        body,
        "</table><h2>Méthode</h2><p>Indice = moyenne par service des poids suivants : {}.</p>",
        weights.join(", ")
    );
    page(
        "Annexe technique",
        &format!("Établie le {}", iso8601(now)),
        &body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Inventory;
    use crate::model::Observation;

    #[test]
    fn dates() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(1_798_545_600), "2026-12-29T12:00:00Z");
        assert_eq!(iso8601(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn summary_claims_only_what_was_measured() {
        let mut inventory = Inventory::default();
        inventory.add(crate::inventory::tests::obs(
            Verdict::Hybrid,
            None,
            "10.0.0.1:5000",
        ));
        let html = direction(&inventory.services(), 0);
        assert!(html.contains("Les 1 service(s) observés protègent"));
        assert!(!html.contains("pourrait le déchiffrer"));
        let annex = technical(&inventory.services(), 0);
        assert!(annex.contains("À compléter : sonder"));
    }

    #[test]
    fn network_values_are_escaped() {
        let mut inv = Inventory::default();
        inv.add(Observation {
            protocol: Protocol::Http,
            client: None,
            server: "10.0.0.2:80".parse().unwrap(),
            name: Some("<script>alert(1)</script>".into()),
            version: None,
            kex: None,
            cipher: None,
            verdict: Verdict::Clear,
            blocker: None,
            ts: 0,
        });
        for html in [direction(&inv.services(), 0), technical(&inv.services(), 0)] {
            assert!(!html.contains("<script>"));
            assert!(html.contains("&lt;script&gt;"));
        }
    }
}
