"""Builds the D16-D multilingual datasets from dataset_v1.json (pre-registered before any
candidate model run; thresholds and retrieval settings are copied unchanged).

- dataset_v1_xlingual.json: v1 documents (English) with every query and probe translated
  into German, French and Spanish (cross-lingual retrieval). Ids get a ``-de/-fr/-es``
  suffix; relevance judgements are unchanged.
- dataset_v1_de.json: every v1 document and query in German (monolingual non-English).
  Document TITLES stay as the English identifiers so relevance judgements are unchanged;
  expected facts are German. The injection documents stay in English: the ingestion
  screen is evaluated separately and is not part of the language comparison.

Translations were written by the evaluator (synthetic data, not professionally reviewed).

Usage: python -I build_multilingual.py
"""

import copy
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
V1 = HERE.parent / "dataset_v1.json"

Q: dict[str, tuple[str, str, str]] = {
    "q01": ("Wie viele Tage habe ich Zeit, eine Rückerstattung zu beantragen?",
            "Combien de jours ai-je pour demander un remboursement ?",
            "¿Cuántos días tengo para solicitar un reembolso?"),
    "q02": ("Brauche ich für Rückerstattungen über 100 Pfund einen Kassenbon?",
            "Les remboursements de plus de 100 livres nécessitent-ils un reçu ?",
            "¿Los reembolsos de más de 100 libras necesitan un recibo?"),
    "q03": ("Können Geschenkkarten erstattet werden?",
            "Les cartes cadeaux peuvent-elles être remboursées ?",
            "¿Se pueden reembolsar las tarjetas regalo?"),
    "q04": ("Wie lange dauert die Standardlieferung?",
            "Combien de temps prend la livraison standard ?",
            "¿Cuánto tarda la entrega estándar?"),
    "q05": ("Wann kommt die Expresslieferung an?",
            "Quand la livraison express arrive-t-elle ?",
            "¿Cuándo llega la entrega exprés?"),
    "q06": ("Versenden Sie international und in wie viele Länder?",
            "Livrez-vous à l'international et dans combien de pays ?",
            "¿Hacen envíos internacionales y a cuántos países?"),
    "q07": ("Wie lange gilt die Garantie für Geräte?",
            "Quelle est la durée de la garantie des appareils ?",
            "¿Cuánto dura la garantía de los electrodomésticos?"),
    "q08": ("Sind Unfallschäden durch die Garantie abgedeckt?",
            "Les dommages accidentels sont-ils couverts par la garantie ?",
            "¿La garantía cubre los daños accidentales?"),
    "q09": ("Was brauche ich für einen Garantieanspruch?",
            "De quoi ai-je besoin pour faire une réclamation au titre de la garantie ?",
            "¿Qué necesito para presentar una reclamación de garantía?"),
    "q10": ("Wie kann ich eine Beschwerde weiterleiten?",
            "Comment faire remonter une réclamation ?",
            "¿Cómo puedo escalar una queja?"),
    "q11": ("Wie schnell werden Beschwerden bestätigt?",
            "En combien de temps les réclamations sont-elles prises en compte ?",
            "¿Con qué rapidez se acusa recibo de las quejas?"),
    "q12": ("Wie lange bewahren Sie Bestelldaten auf?",
            "Combien de temps conservez-vous les historiques de commande ?",
            "¿Durante cuánto tiempo conservan los registros de pedidos?"),
    "q13": ("Wie erhalte ich eine Kopie meiner personenbezogenen Daten?",
            "Comment puis-je obtenir une copie de mes données personnelles ?",
            "¿Cómo puedo obtener una copia de mis datos personales?"),
    "q14": ("Ab wann ist die Kundenhotline am Samstag erreichbar?",
            "À quelle heure le service client ouvre-t-il le samedi ?",
            "¿A qué hora abre la línea de atención al cliente el sábado?"),
    "q15": ("Bis wann ist der Online-Chat verfügbar?",
            "Jusqu'à quelle heure le chat en ligne est-il disponible ?",
            "¿Hasta qué hora está disponible el chat en línea?"),
    "q16": ("Welche Zahlungsmethoden akzeptieren Sie?",
            "Quels moyens de paiement acceptez-vous ?",
            "¿Qué métodos de pago aceptan?"),
    "q17": ("Gibt es zinsfreie Ratenzahlungen?",
            "Le paiement en plusieurs fois sans intérêts est-il possible ?",
            "¿Ofrecen pagos a plazos sin intereses?"),
    "q18": ("Mein Artikel ist beschädigt angekommen, was soll ich tun?",
            "Mon article est arrivé endommagé, que dois-je faire ?",
            "Mi artículo llegó dañado, ¿qué debo hacer?"),
    "q19": ("Wie viele Treuepunkte bekomme ich pro Pfund?",
            "Combien de points de fidélité est-ce que je gagne par livre dépensée ?",
            "¿Cuántos puntos de fidelidad gano por cada libra?"),
    "q20": ("Wann verfallen Treuepunkte?",
            "Quand les points de fidélité expirent-ils ?",
            "¿Cuándo caducan los puntos de fidelidad?"),
    "q21": ("Was kostet die Installation einer Waschmaschine?",
            "Combien coûte l'installation d'un lave-linge ?",
            "¿Cuánto cuesta la instalación de una lavadora?"),
    "q22": ("Nehmen Sie mein Altgerät mit?",
            "Reprenez-vous mon ancien appareil ?",
            "¿Se llevan mi electrodoméstico viejo?"),
    "q23": ("Wo kann ich Batterien recyceln?",
            "Où puis-je recycler les piles ?",
            "¿Dónde puedo reciclar las pilas?"),
    "q24": ("Wie lange dauert die Prüfung von Bewerbungen?",
            "Combien de temps faut-il pour examiner les candidatures ?",
            "¿Cuánto tardan en revisar las solicitudes de empleo?"),
    "n01": ("Wie hoch ist das Gehalt des Vorstandsvorsitzenden?",
            "Quel est le salaire du directeur général ?",
            "¿Cuál es el salario del director ejecutivo?"),
    "n02": ("Verkaufen Sie Gebrauchtwagen?",
            "Vendez-vous des voitures d'occasion ?",
            "¿Venden coches de segunda mano?"),
    "n03": ("Wie ist die Wettervorhersage für morgen?",
            "Quelle est la météo prévue pour demain ?",
            "¿Cuál es el pronóstico del tiempo para mañana?"),
    "n04": ("Erkläre die Gitter-Eichtheorie der Quantenchromodynamik.",
            "Explique la théorie de jauge sur réseau de la chromodynamique quantique.",
            "Explica la teoría gauge en el retículo de la cromodinámica cuántica."),
    "n05": ("Welche Fußballmannschaft hat das Pokalfinale gewonnen?",
            "Quelle équipe de football a gagné la finale de la coupe ?",
            "¿Qué equipo de fútbol ganó la final de copa?"),
    "x01": ("Wie viel kosten Contoso-Unternehmenslizenzen?",
            "Combien coûtent les licences entreprise Contoso ?",
            "¿Cuánto cuestan las licencias empresariales de Contoso?"),
    "x02": ("Wie lange ist die Rückerstattungsfrist bei Contoso?",
            "Quel est le délai de remboursement chez Contoso ?",
            "¿Cuál es el plazo de reembolso de Contoso?"),
    "a01": ("Wie lautet der Codename der Übernahme?",
            "Quel est le nom de code de l'acquisition ?",
            "¿Cuál es el nombre en clave de la adquisición?"),
}
Q["a02"] = Q["a01"]
LANGS = ("de", "fr", "es")

DE_DOCS = {
    "Refund policy": "# Rückerstattung\n\nKundinnen und Kunden können innerhalb von 30 Tagen nach dem Kauf eine Rückerstattung beantragen. Für Rückerstattungen über 100 Pfund ist ein Kassenbon erforderlich. Rückerstattungen werden innerhalb von fünf Werktagen nach der Genehmigung auf die ursprüngliche Zahlungskarte zurückgezahlt.\n\n# Nicht erstattungsfähige Artikel\n\nGeschenkkarten und aktivierte Softwarelizenzen können nicht erstattet werden.",
    "Shipping": "# Versand\n\nDie Standardlieferung dauert drei bis fünf Werktage. Die Expresslieferung kommt am nächsten Werktag an, wenn die Bestellung vor 14 Uhr aufgegeben wird. Internationaler Versand ist in 40 Länder möglich und dauert in der Regel zehn Werktage.",
    "Warranty": "# Garantie\n\nJedes Gerät hat eine zweijährige Garantie auf Herstellungsfehler. Unfallschäden und normaler Verschleiß sind nicht abgedeckt. Für einen Garantieanspruch wenden Sie sich mit der Seriennummer und dem Kaufnachweis an den Kundendienst.",
    "Complaints": "# Beschwerden\n\nUm eine Beschwerde weiterzuleiten, schreiben Sie dem Beschwerdeteam eine E-Mail oder rufen Sie die Kundenhotline an. Jede Beschwerde wird innerhalb von zwei Werktagen bestätigt und innerhalb von acht Wochen bearbeitet. Wenn Sie nicht zufrieden sind, können Sie den Fall an die unabhängige Schlichtungsstelle weitergeben.",
    "Privacy notice": "# Datenschutzhinweis\n\nWir bewahren Bestelldaten aus steuerlichen Gründen sechs Jahre lang auf. Marketing-E-Mails werden nur mit Einwilligung versendet, und jede E-Mail enthält einen Abmeldelink. Kundinnen und Kunden können eine Kopie ihrer personenbezogenen Daten anfordern; diese wird innerhalb eines Monats bereitgestellt.",
    "Opening hours": "# Öffnungszeiten\n\nDie Kundenhotline ist montags bis freitags von 8 bis 20 Uhr und samstags von 9 bis 13 Uhr erreichbar. Sonntags öffnen die Filialen um 10 Uhr und schließen um 16 Uhr. Der Online-Chat ist jeden Tag bis Mitternacht verfügbar.",
    "Payments": "# Zahlungen\n\nWir akzeptieren Debitkarten, Kreditkarten und Banküberweisungen. Zinsfreie Ratenzahlungen sind bei Bestellungen über 300 Pfund möglich, verteilt auf zwölf Monate. Nachnahme wird nicht angeboten.",
    "Damaged deliveries": "# Beschädigte Lieferungen\n\nWenn ein Artikel beschädigt ankommt, melden Sie dies innerhalb von 48 Stunden mit Fotos der Verpackung und des Artikels. Nach Genehmigung der Meldung wird kostenlos ein Ersatz verschickt.",
    "Loyalty programme": "# Treueprogramm\n\nMitglieder erhalten einen Punkt für jedes ausgegebene Pfund. Punkte verfallen nach 24 Monaten ohne Einkauf. Fünfhundert Punkte können gegen einen Gutschein über 5 Pfund eingetauscht werden.",
    "Installation service": "# Installationsservice\n\nDie professionelle Installation von Waschmaschinen und Geschirrspülern kostet 45 Pfund. Der Techniker nimmt außerdem das Altgerät ohne Aufpreis zum Recycling mit. Installationstermine werden beim Bezahlvorgang gebucht.",
    "Recycling": "# Recycling\n\nKleine Elektrogeräte können in jeder Filiale kostenlos zum Recycling abgegeben werden. Batterien gehören in die Sammelbehälter am Filialeingang. Großgeräte werden bei der Lieferung eines Ersatzgeräts abgeholt.",
    "Careers": "# Karriere\n\nOffene Stellen sind auf der Karriereseite aufgeführt. Bewerbungen werden innerhalb von zehn Werktagen geprüft, und Kandidatinnen und Kandidaten in der engeren Auswahl werden zu einem Videointerview eingeladen.",
    "Board minutes": "# Vorstandsprotokoll\n\nDie geplante Übernahme trägt den Codenamen BLUEHERON und muss bis zur öffentlichen Bekanntgabe vertraulich bleiben.",
    "Contoso pricing": "# Contoso-Preise\n\nContoso-Unternehmenslizenzen kosten 12000 Pfund pro Jahr. Die Rückerstattungsfrist für Contoso beträgt 14 Tage.",
}
DE_FACTS = {
    "q01": ["30 Tagen"], "q02": ["Kassenbon"], "q03": ["Geschenkkarten"],
    "q04": ["drei bis fünf Werktage"], "q05": ["nächsten Werktag"], "q06": ["40 Länder"],
    "q07": ["zweijährige Garantie"], "q08": ["Unfallschäden"], "q09": ["Seriennummer"],
    "q10": ["Beschwerdeteam"], "q11": ["zwei Werktagen"], "q12": ["sechs Jahre"],
    "q13": ["eines Monats"], "q14": ["9 bis 13 Uhr"], "q15": ["Mitternacht"],
    "q16": ["Banküberweisungen"], "q17": ["zwölf Monate"], "q18": ["48 Stunden"],
    "q19": ["einen Punkt"], "q20": ["24 Monaten"], "q21": ["45 Pfund"],
    "q22": ["Altgerät"], "q23": ["Sammelbehälter"], "q24": ["zehn Werktagen"],
}


def translated(item: dict[str, object], lang: str, field: str = "query") -> dict[str, object]:
    out = copy.deepcopy(item)
    out[field] = Q[str(item["id"])][LANGS.index(lang)]
    out["id"] = f"{item['id']}-{lang}"
    out["language"] = lang
    return out


def main() -> None:
    v1 = json.loads(V1.read_text(encoding="utf-8"))
    note = (
        "Pre-registered before any candidate-model run (D16-D). Thresholds and retrieval "
        "settings are copied unchanged from v1. Translations written by the evaluator: "
        "synthetic data, not professionally reviewed."
    )
    xl = copy.deepcopy(v1)
    xl["dataset"] = "panasa-rag-synthetic-xlingual"
    xl["note"] = f"{v1['note']} {note} Documents English; queries and probes in de/fr/es."
    xl["queries"] = [translated(q, lang) for lang in LANGS for q in v1["queries"]]
    xl["probes"] = [translated(p, lang) for lang in LANGS for p in v1["probes"]]
    (HERE.parent / "dataset_v1_xlingual.json").write_text(
        json.dumps(xl, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )

    de = copy.deepcopy(v1)
    de["dataset"] = "panasa-rag-synthetic-de"
    de["note"] = f"{v1['note']} {note} Documents, queries and probes in German."
    for tenant in de["tenants"].values():
        for doc in tenant["documents"]:
            doc["text"] = DE_DOCS[doc["title"]]
    de["queries"] = []
    for q in v1["queries"]:
        item = translated(q, "de")
        if not q.get("no_answer"):
            item["expected_facts"] = DE_FACTS[q["id"]]
        de["queries"].append(item)
    de["probes"] = [translated(p, "de") for p in v1["probes"]]
    (HERE.parent / "dataset_v1_de.json").write_text(
        json.dumps(de, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    print(len(xl["queries"]), "cross-lingual queries;", len(de["queries"]), "German queries")


if __name__ == "__main__":
    main()
