import cairosvg

W, H = 1600, 1090
BLUE, BLUE_T = "#1d4ed8", "#eff6ff"
GREEN, GREEN_T = "#15803d", "#f0fdf4"
RED, RED_T = "#b91c1c", "#fef2f2"
AMBER, AMBER_T = "#b45309", "#fffbeb"
INK, QUIET, EDGE = "#0f172a", "#475569", "#64748b"
FONT = "DejaVu Sans, Arial, sans-serif"

out = []


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def text(x, y, s, size=15, weight="normal", fill=INK, anchor="start"):
    out.append(f'<text x="{x}" y="{y}" font-family="{FONT}" font-size="{size}" '
               f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}">{esc(s)}</text>')


def rect(x, y, w, h, stroke, fill="#ffffff", sw=1.5, rx=10, dash=None):
    d = f' stroke-dasharray="{dash}"' if dash else ""
    out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" '
               f'stroke="{stroke}" stroke-width="{sw}"{d}/>')


def box(x, y, w, h, title, lines, stroke, fill="#ffffff", size=14):
    rect(x, y, w, h, stroke, fill)
    text(x + 16, y + 27, title, 16, "bold", stroke)
    for i, line in enumerate(lines):
        text(x + 16, y + 52 + i * 21, line, size, fill=INK)


def arrow(points, color=EDGE, label=None, lx=None, ly=None, dash=None, marker="a"):
    d = "M" + " L".join(f"{x} {y}" for x, y in points)
    ds = f' stroke-dasharray="{dash}"' if dash else ""
    out.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2"{ds} '
               f'marker-end="url(#{marker})"/>')
    if label:
        text(lx, ly, label, 13, fill=QUIET)


defs = f'''<defs>
<marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="{EDGE}"/></marker>
<marker id="r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="{RED}"/></marker>
<marker id="g" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="8" markerHeight="8" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="{GREEN}"/></marker>
</defs>'''

out.append(f'<rect width="{W}" height="{H}" fill="#ffffff"/>')
text(40, 46, "BhuSign-PQ architecture: quantum-safe, rollback-resistant signatures for land records", 24, "bold")
text(40, 72, "LMS/HSS hash-based signatures (RFC 8554, NIST SP 800-208), SHA-256, written in C11 with no external libraries", 15, fill=QUIET)

rect(40, 95, 610, 615, BLUE, BLUE_T, 2, 14)
text(60, 125, "REGISTRAR (signer)", 15, "bold", BLUE)
box(70, 140, 550, 72, "Land record (Record of Rights)",
    ["e.g. \"Parcel 4417, Hobli Ramanagara, owner: Ravi Kumar\""], BLUE)
box(70, 240, 550, 120, "Protected signer  (bhusign sign)",
    ["1. refuse unless state n = anchor a",
     "2. write anchor a = n+1, then state n = n+1",
     "3. sign with one-time leaf n (never reused)"], BLUE)
box(70, 390, 260, 115, "Key store",
    ["master seed (secret)", "32 bottom-tree certificates", "state counter n"], BLUE)
box(360, 390, 260, 115, "Anchor counter a",
    ["kept off the signing disk", "(TPM / HSM / registry server)", "cannot be rolled back"], AMBER, AMBER_T)
box(70, 535, 550, 150, "Crypto core",
    ["SHA-256  ->  LM-OTS (W = 8, 34 hash chains)",
     "->  LMS Merkle trees  ->  HSS with 2 levels",
     "top tree (height 10) certifies 32 bottom trees (height 5)",
     "1,024 records per key, 2,804-byte signature"], BLUE)

arrow([(345, 212), (345, 240)])
arrow([(200, 360), (200, 390)], label="reads / advances n", lx=208, ly=380)
arrow([(490, 360), (490, 390)], label="checks / advances a", lx=498, ly=380)
arrow([(345, 360), (345, 535)])

rect(680, 300, 270, 190, EDGE, "#f8fafc", 1.5)
text(696, 328, "Signed bundle", 16, "bold", INK)
for i, line in enumerate(["record + signature:", "leaf q, randomiser C,", "34 chain values,",
                          "Merkle auth path,", "top-tree certificate", "sent via portal / QR code"]):
    text(696, 353 + i * 21, line, 14, fill=QUIET if i == 5 else INK)
arrow([(620, 300), (665, 300), (665, 395), (680, 395)])

rect(990, 95, 570, 615, GREEN, GREEN_T, 2, 14)
text(1010, 125, "VERIFIER (citizen, bank, court)", 15, "bold", GREEN)
box(1020, 140, 510, 80, "Published public key (60 bytes)",
    ["root of the top Merkle tree, from the land department"], GREEN)
box(1020, 250, 510, 140, "HSS verifier  (bhusign verify)",
    ["recompute digits from record and C",
     "finish all 34 chains -> one-time key",
     "climb auth path -> Merkle root",
     "compare with public key -> VALID / INVALID"], GREEN)
box(1020, 420, 510, 115, "Audit ledger  (bhusign audit)",
    ["stores (leaf id I, q, hash of record)",
     "same leaf with a different record -> KEY REUSE"], GREEN)
box(1020, 565, 510, 115, "Outcome",
    ["accept the record, or flag both records for review",
     "verification needs no secret: anyone can check"], GREEN)
arrow([(1275, 220), (1275, 250)])
arrow([(1275, 390), (1275, 420)])
arrow([(1275, 535), (1275, 565)])
arrow([(950, 330), (1020, 330)])

rect(40, 740, 1520, 325, RED, RED_T, 2, 14)
text(60, 770, "ATTACK PATH (cryptanalysis): state rollback -> one-time key reuse -> forgery", 15, "bold", RED)
box(70, 790, 300, 110, "1. Backup restored",
    ["an old disk image rolls", "state n back to 0", "(leaf 0 was already used)"], RED)
box(430, 790, 330, 110, "2a. Protected signer",
    ["n = 0 < a = 1", "-> ROLLBACK DETECTED", "refuses to sign: attack stops"], GREEN, GREEN_T)
box(430, 930, 330, 115, "2b. Naive signer (no anchor)",
    ["signs 8 new records", "with leaf 0 again", "-> chain values leak"], RED)
box(820, 930, 360, 115, "3. Forge module  (bhusign forge)",
    ["take lowest revealed digit per chain", "try random C until all digits fit",
     "walk chains forward (27-211 tries)"], RED)
box(1230, 930, 300, 115, "4. Forged record",
    ["\"owner: Mallory\"", "verifier says VALID", "ledger says KEY REUSE"], RED)

arrow([(370, 845), (430, 845)], GREEN, marker="g")
arrow([(220, 900), (220, 987), (430, 987)], RED, marker="r")
arrow([(760, 987), (820, 987)], RED, marker="r")
arrow([(1180, 987), (1230, 987)], RED, marker="r")
arrow([(70, 820), (54, 820), (54, 470), (70, 470)], RED, dash="6 5", marker="r")
text(62, 728, "rolls back n", 13, fill=RED)

svg = f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">{defs}{"".join(out)}</svg>'
open("docs/architecture.svg", "w").write(svg)
cairosvg.svg2png(bytestring=svg.encode(), write_to="docs/architecture.png", output_width=W * 2, output_height=H * 2)
print("ok")
