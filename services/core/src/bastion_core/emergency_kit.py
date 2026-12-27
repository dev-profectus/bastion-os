from __future__ import annotations

from datetime import UTC, datetime

from fpdf import FPDF

from bastion_core.models import BackupTarget, Language


def generate_emergency_kit_pdf(
    *,
    box_name: str,
    box_fingerprint: str,
    recovery_key: str,
    language: Language,
    backup_target: BackupTarget,
) -> bytes:
    """Render a clean bilingual printable Emergency Kit PDF strictly in memory."""
    def _safe(txt: str) -> str:
        return txt.encode("latin-1", "replace").decode("latin-1")

    is_pt = language == Language.PT
    pdf = FPDF()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    # Header band
    pdf.set_fill_color(15, 23, 42)
    pdf.rect(0, 0, 210, 34, style="F")
    pdf.set_text_color(248, 250, 252)
    pdf.set_font("Helvetica", "B", 20)
    pdf.set_xy(15, 9)
    title = "BastionOS - Kit de Emergencia" if is_pt else "BastionOS - Emergency Kit"
    pdf.cell(0, 10, title, new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    pdf.set_x(15)
    subtitle = (
        "Guarda esta folha num local fisico seguro em casa. Nunca a partilhes online."
        if is_pt
        else "Store this sheet in a safe physical place at home. Never share it online."
    )
    pdf.cell(0, 6, subtitle)

    # Box metadata
    pdf.set_text_color(15, 23, 42)
    pdf.set_xy(15, 44)
    pdf.set_font("Helvetica", "B", 12)
    meta_hdr = "Identificacao da Tua Caixa" if is_pt else "Your Appliance Details"
    pdf.cell(0, 8, meta_hdr, new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)
    created = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    target_label = {
        BackupTarget.USB: "Disco USB (AES-256)" if is_pt else "External USB (AES-256)",
        BackupTarget.LOCAL: (
            "Repositorio Local (AES-256)" if is_pt else "Local Repository (AES-256)"
        ),
        BackupTarget.CLOUD: "Cloud Encriptada Zero-Knowledge" if is_pt else "Zero-Knowledge Cloud",
        BackupTarget.NONE: "Ainda nao configurado" if is_pt else "Not configured yet",
    }[backup_target]
    rows = [
        ("Nome da Caixa:" if is_pt else "Box Name:", _safe(box_name)),
        ("Impressao Digital:" if is_pt else "Box Fingerprint:", box_fingerprint),
        ("Destino das Copias:" if is_pt else "Backup Target:", target_label),
        ("Emitido em:" if is_pt else "Generated at:", created),
    ]
    for label, value in rows:
        pdf.set_x(15)
        pdf.set_font("Helvetica", "B", 10)
        pdf.cell(45, 7, label)
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(0, 7, value, new_x="LMARGIN", new_y="NEXT")

    # Recovery Key highlight box
    pdf.ln(6)
    y_box = pdf.get_y()
    pdf.set_fill_color(241, 245, 249)
    pdf.set_draw_color(14, 116, 144)
    pdf.set_line_width(0.6)
    pdf.rect(15, y_box, 180, 30, style="DF")
    pdf.set_xy(20, y_box + 5)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(14, 116, 144)
    key_lbl = (
        "CHAVE DE RECUPERACAO DA CAIXA"
        if is_pt
        else "RECOVERY KEY OF YOUR BOX"
    )
    pdf.cell(0, 7, key_lbl, new_x="LMARGIN", new_y="NEXT")
    pdf.set_x(20)
    pdf.set_font("Courier", "B", 16)
    pdf.set_text_color(15, 23, 42)
    pdf.cell(0, 12, _safe(recovery_key))

    # Human recovery steps
    pdf.set_xy(15, y_box + 40)
    pdf.set_font("Helvetica", "B", 12)
    steps_hdr = (
        "Como Recuperar a Caixa se Perderes o Teu Computador"
        if is_pt
        else "How to Recover Your Box if You Lose Your Computer"
    )
    pdf.cell(0, 8, steps_hdr, new_x="LMARGIN", new_y="NEXT")
    pdf.set_font("Helvetica", "", 10)

    steps = (
        [
            "1. Instala a app Bastion num computador ligado ao Wi-Fi ou cabo da tua casa.",
            "2. Quando a app encontrar a tua caixa, escolhe 'Recuperar com Kit de Emergencia'.",
            "3. Escreve a chave acima. Esse computador passa a controlar a caixa e os anteriores "
            "deixam de o fazer.",
            "4. Guarda o Kit novo que a app mostra e destroi esta folha, que deixa de servir.",
            "As copias de seguranca tem outra chave: guarda tambem, fora da caixa, uma copia de "
            "/etc/bastion/restic.key.",
        ]
        if is_pt
        else [
            "1. Install the Bastion app on a computer connected to your home network.",
            "2. When the app finds your box, choose 'Recover with Emergency Kit'.",
            "3. Type the key above. That computer takes control of the box, and the ones before "
            "lose it.",
            "4. Save the new Kit that the app shows and destroy this sheet, which stops working.",
            "The backups have another key: also keep a copy of /etc/bastion/restic.key somewhere "
            "other than the box.",
        ]
    )
    for step in steps:
        pdf.set_x(15)
        pdf.multi_cell(180, 7, step)
        pdf.ln(1)

    pdf.ln(8)
    pdf.set_x(15)
    pdf.set_font("Helvetica", "I", 9)
    pdf.set_text_color(100, 116, 139)
    footer = (
        "Quem tiver esta folha e estiver na tua rede pode controlar a caixa. Se a perderes, cria "
        "um Kit novo na app, em Seguranca. Esta chave nao desencripta os teus dados e nunca sai "
        "da tua casa."
        if is_pt
        else "Whoever has this sheet and is on your network can control the box. If you lose it, "
        "make a new Kit in the app, under Security. This key does not decrypt your data and never "
        "leaves your home."
    )
    pdf.multi_cell(180, 5, footer)

    return bytes(pdf.output())
