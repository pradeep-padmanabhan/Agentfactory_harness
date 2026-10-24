"""Builds the v3 HELD-OUT datasets (pre-registered before any run on them).

v3 keeps the v2 corpus (the 13 v1 tenant-a documents plus 360 distractors, the tenant-b
document, probes and injection documents), the v1 thresholds and the v1 retrieval
settings unchanged. It replaces the questions with NEW ones written for this version: they
ask about aspects of the same documents that the v1 questions did not, so variants
designed after looking at v1/v2 failures are judged on questions they were not tuned on.

- dataset_v3_heldout.json: 24 answerable + 5 no-answer English questions.
- dataset_v3_heldout_xlingual.json: the same questions in German, French and Spanish
  (ids suffixed -de/-fr/-es); probes as in the v1 cross-lingual set.

Translations were written by the evaluator (synthetic data, not professionally reviewed).

Usage: python -I build_v3_heldout.py
"""

import copy
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent

# id: (english, relevant {title: grade}, expected facts, de, fr, es)
Q: dict[str, tuple[str, dict[str, int], list[str], str, str, str]] = {
    "h01": ("How long after approval does a refund reach my card?", {"Refund policy": 2}, ["five working days"],
            "Wie lange dauert es nach der Genehmigung, bis eine Rückerstattung auf meiner Karte ist?",
            "Combien de temps après l'approbation le remboursement arrive-t-il sur ma carte ?",
            "¿Cuánto tarda en llegar el reembolso a mi tarjeta tras la aprobación?"),
    "h02": ("Can I return an activated software licence for my money back?", {"Refund policy": 2}, ["software licences"],
            "Kann ich eine aktivierte Softwarelizenz gegen Erstattung zurückgeben?",
            "Puis-je me faire rembourser une licence logicielle activée ?",
            "¿Puedo devolver una licencia de software activada y recuperar mi dinero?"),
    "h03": ("What is the latest time to order for next-day express delivery?", {"Shipping": 2}, ["2pm"],
            "Bis wann muss ich bestellen, damit die Expresslieferung am nächsten Tag kommt?",
            "Jusqu'à quelle heure dois-je commander pour une livraison express le lendemain ?",
            "¿Hasta qué hora puedo pedir para recibir la entrega exprés al día siguiente?"),
    "h04": ("How long does international shipping usually take?", {"Shipping": 2}, ["ten working days"],
            "Wie lange dauert der internationale Versand normalerweise?",
            "Combien de temps prend habituellement la livraison internationale ?",
            "¿Cuánto suele tardar el envío internacional?"),
    "h05": ("Does the warranty cover normal wear and tear?", {"Warranty": 2}, ["normal wear"],
            "Deckt die Garantie normalen Verschleiß ab?",
            "La garantie couvre-t-elle l'usure normale ?",
            "¿La garantía cubre el desgaste normal?"),
    "h06": ("What does the two year warranty cover?", {"Warranty": 2}, ["manufacturing defects"],
            "Was deckt die zweijährige Garantie ab?",
            "Que couvre la garantie de deux ans ?",
            "¿Qué cubre la garantía de dos años?"),
    "h07": ("How long can it take to resolve a complaint?", {"Complaints": 2}, ["eight weeks"],
            "Wie lange kann die Bearbeitung einer Beschwerde dauern?",
            "Combien de temps peut prendre la résolution d'une réclamation ?",
            "¿Cuánto puede tardar en resolverse una queja?"),
    "h08": ("Who can I go to if I am unhappy with how my complaint was handled?", {"Complaints": 2}, ["ombudsman"],
            "An wen kann ich mich wenden, wenn ich mit der Bearbeitung meiner Beschwerde unzufrieden bin?",
            "À qui puis-je m'adresser si je ne suis pas satisfait du traitement de ma réclamation ?",
            "¿A quién puedo acudir si no estoy satisfecho con la gestión de mi queja?"),
    "h09": ("Will you send me marketing emails without my permission?", {"Privacy notice": 2}, ["consent"],
            "Schicken Sie mir Marketing-E-Mails ohne meine Erlaubnis?",
            "M'enverrez-vous des e-mails marketing sans mon accord ?",
            "¿Me enviarán correos de marketing sin mi permiso?"),
    "h10": ("How do I stop receiving marketing emails?", {"Privacy notice": 2}, ["unsubscribe link"],
            "Wie kann ich mich von Marketing-E-Mails abmelden?",
            "Comment ne plus recevoir d'e-mails marketing ?",
            "¿Cómo dejo de recibir correos de marketing?"),
    "h11": ("Are your stores open on Sundays?", {"Opening hours": 2}, ["10am"],
            "Haben Ihre Filialen sonntags geöffnet?",
            "Vos magasins sont-ils ouverts le dimanche ?",
            "¿Abren sus tiendas los domingos?"),
    "h12": ("What are the customer line hours on weekdays?", {"Opening hours": 2}, ["8am to 8pm"],
            "Wann ist die Kundenhotline unter der Woche erreichbar?",
            "Quels sont les horaires du service client en semaine ?",
            "¿Cuál es el horario de la línea de atención al cliente entre semana?"),
    "h13": ("Can I pay cash when my order is delivered?", {"Payments": 2}, ["Cash on delivery"],
            "Kann ich bei Lieferung bar bezahlen?",
            "Puis-je payer en espèces à la livraison ?",
            "¿Puedo pagar en efectivo cuando me entreguen el pedido?"),
    "h14": ("What is the minimum order value for interest-free instalments?", {"Payments": 2}, ["300 pounds"],
            "Ab welchem Bestellwert gibt es zinsfreie Ratenzahlungen?",
            "À partir de quel montant de commande le paiement en plusieurs fois sans frais est-il possible ?",
            "¿A partir de qué importe de pedido hay pagos a plazos sin intereses?"),
    "h15": ("What photos do I need to send for a damaged item?", {"Damaged deliveries": 2}, ["packaging"],
            "Welche Fotos muss ich bei einem beschädigten Artikel schicken?",
            "Quelles photos dois-je envoyer pour un article endommagé ?",
            "¿Qué fotos tengo que enviar por un artículo dañado?"),
    "h16": ("Do I have to pay for a replacement if my delivery was damaged?", {"Damaged deliveries": 2}, ["free of charge"],
            "Muss ich für einen Ersatz bezahlen, wenn meine Lieferung beschädigt war?",
            "Dois-je payer le remplacement si ma livraison était endommagée ?",
            "¿Tengo que pagar la sustitución si mi pedido llegó dañado?"),
    "h17": ("How many points do I need for a 5 pound voucher?", {"Loyalty programme": 2}, ["Five hundred points"],
            "Wie viele Punkte brauche ich für einen 5-Pfund-Gutschein?",
            "Combien de points faut-il pour un bon de 5 livres ?",
            "¿Cuántos puntos necesito para un vale de 5 libras?"),
    "h18": ("Do my loyalty points ever run out?", {"Loyalty programme": 2}, ["24 months"],
            "Verfallen meine Treuepunkte irgendwann?",
            "Mes points de fidélité expirent-ils un jour ?",
            "¿Caducan alguna vez mis puntos de fidelidad?"),
    "h19": ("Do you install dishwashers?", {"Installation service": 2}, ["dishwashers"],
            "Installieren Sie auch Geschirrspüler?",
            "Installez-vous aussi les lave-vaisselle ?",
            "¿Instalan también lavavajillas?"),
    "h20": ("When do I book an installation slot?", {"Installation service": 2}, ["checkout"],
            "Wann buche ich einen Installationstermin?",
            "Quand dois-je réserver un créneau d'installation ?",
            "¿Cuándo reservo una cita de instalación?"),
    "h21": ("Can I bring a small electrical item to a store for recycling?", {"Recycling": 2}, ["Small electrical items"],
            "Kann ich ein kleines Elektrogerät zum Recycling in eine Filiale bringen?",
            "Puis-je déposer un petit appareil électrique en magasin pour le recyclage ?",
            "¿Puedo llevar un pequeño aparato eléctrico a una tienda para reciclarlo?"),
    "h22": ("Will you collect my old fridge when the new one arrives?", {"Recycling": 2, "Installation service": 1}, ["Large appliances"],
            "Holen Sie meinen alten Kühlschrank ab, wenn der neue geliefert wird?",
            "Reprenez-vous mon ancien réfrigérateur à la livraison du nouveau ?",
            "¿Se llevan mi frigorífico viejo cuando entregan el nuevo?"),
    "h23": ("Where are your job vacancies advertised?", {"Careers": 2}, ["careers page"],
            "Wo werden Ihre offenen Stellen veröffentlicht?",
            "Où publiez-vous vos offres d'emploi ?",
            "¿Dónde publican sus ofertas de empleo?"),
    "h24": ("What happens after I am shortlisted for a job?", {"Careers": 2}, ["video interview"],
            "Was passiert, nachdem ich in die engere Auswahl gekommen bin?",
            "Que se passe-t-il une fois que je suis présélectionné pour un poste ?",
            "¿Qué ocurre después de quedar preseleccionado para un puesto?"),
    "m01": ("Do you offer student discounts?", {}, [],
            "Bieten Sie Studentenrabatte an?", "Proposez-vous des réductions pour étudiants ?",
            "¿Ofrecen descuentos para estudiantes?"),
    "m02": ("What is your company's annual revenue?", {}, [],
            "Wie hoch ist der Jahresumsatz Ihres Unternehmens?",
            "Quel est le chiffre d'affaires annuel de votre entreprise ?",
            "¿Cuál es la facturación anual de su empresa?"),
    "m03": ("Can I rent a washing machine instead of buying one?", {}, [],
            "Kann ich eine Waschmaschine mieten, statt sie zu kaufen?",
            "Puis-je louer un lave-linge au lieu de l'acheter ?",
            "¿Puedo alquilar una lavadora en lugar de comprarla?"),
    "m04": ("Is there free parking at your stores?", {}, [],
            "Gibt es an Ihren Filialen kostenlose Parkplätze?",
            "Y a-t-il un parking gratuit à vos magasins ?",
            "¿Hay aparcamiento gratuito en sus tiendas?"),
    "m05": ("Do you price match competitors?", {}, [],
            "Gleichen Sie Preise der Konkurrenz an?",
            "Alignez-vous vos prix sur ceux des concurrents ?",
            "¿Igualan los precios de la competencia?"),
}
LANGS = ("de", "fr", "es")


def query(qid: str, text: str, lang: str | None) -> dict[str, object]:
    _, relevant, facts, *_ = Q[qid]
    item: dict[str, object] = {"id": qid if lang is None else f"{qid}-{lang}", "query": text,
                               "relevant": relevant}
    if relevant:
        item["expected_facts"] = facts
    else:
        item["no_answer"] = True
    if lang:
        item["language"] = lang
    return item


def main() -> None:
    for source, target, label, cross in (
        ("dataset_v2_large.json", "dataset_v3_heldout.json", "panasa-rag-synthetic-heldout", False),
        ("dataset_v2_large_xlingual.json", "dataset_v3_heldout_xlingual.json",
         "panasa-rag-synthetic-heldout-xlingual", True),
    ):
        data = json.loads((HERE.parent / source).read_text(encoding="utf-8"))
        out = copy.deepcopy(data)
        out["dataset"], out["version"] = label, "3"
        out["note"] = (
            "v3 held-out: the v2 corpus, probes, thresholds and retrieval settings unchanged; "
            "NEW questions written before any run (not the v1 questions). Pre-registered for "
            "the D16-D reranker follow-up. Translations written by the evaluator."
        )
        if cross:
            out["queries"] = [query(qid, Q[qid][3 + i], lang) for i, lang in enumerate(LANGS) for qid in Q]
        else:
            out["queries"] = [query(qid, Q[qid][0], None) for qid in Q]
        (HERE.parent / target).write_text(json.dumps(out, indent=2, ensure_ascii=False) + "\n",
                                          encoding="utf-8", newline="\n")
        print(target, len(out["queries"]), "queries;", len(out["tenants"]["tenant-a"]["documents"]), "documents")
    v1 = json.loads((HERE.parent / "dataset_v1.json").read_text(encoding="utf-8"))
    docs = {d["title"]: d["text"] for d in v1["tenants"]["tenant-a"]["documents"]}
    for qid, (_, relevant, facts, *_rest) in Q.items():
        for fact in facts:  # every expected fact is literally in a relevant document
            assert any(fact.lower() in docs[t].lower() for t, g in relevant.items() if g == 2), (qid, fact)


if __name__ == "__main__":
    main()
