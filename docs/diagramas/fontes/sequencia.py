"""Figura 2 - sequencia de uma chamada protegida (polegadas reais: 6.0 x 4.3 in)."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle

plt.rcParams["font.family"] = "DejaVu Sans"
W, H = 6.0, 4.68
fig = plt.figure(figsize=(W, H), dpi=300)
ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, W); ax.set_ylim(0, H); ax.axis("off")
FS = 5.6

parts = ["Cliente\n(lojista)", "Audit\nInterceptor", "JWT\nInterceptor", "RBAC\nInterceptor",
         "CatalogService\n(ABAC)", "PostgreSQL", "audit-service\n(mTLS)"]
X = [0.42, 1.27, 2.07, 2.87, 3.72, 4.62, 5.5]
TOP = H - 0.25
for i, (x, p) in enumerate(zip(X, parts)):
    ax.add_patch(FancyBboxPatch((x - 0.38, TOP - 0.19), 0.76, 0.38, boxstyle="round,pad=0,rounding_size=0.04",
                                fc="#EAEAEA" if i in (0, 6) else "white", ec="#222", lw=0.7, zorder=3))
    ax.text(x, TOP, p, ha="center", va="center", fontsize=FS + 0.3, fontweight="bold", linespacing=1.1, zorder=4)
    ax.plot([x, x], [TOP - 0.19, 0.05], color="#999", lw=0.6, ls=(0, (3, 2)), zorder=1)

y = [TOP - 0.42]
STEP = 0.245


def nxt():
    y[0] -= STEP
    return y[0] + STEP


def msg(a, b, txt, dashed=False, align="center"):
    yy = nxt()
    ax.annotate("", xy=(X[b], yy), xytext=(X[a], yy), zorder=2,
                arrowprops=dict(arrowstyle="-|>", lw=0.7, color="#111", ls="--" if dashed else "-",
                                mutation_scale=6, shrinkA=0, shrinkB=0))
    if align == "center":
        x, ha = (X[a] + X[b]) / 2, "center"
    else:  # rotulo comeca na origem da seta
        x, ha = X[min(a, b)] + 0.05, "left"
    ax.text(x, yy + 0.07, txt, ha=ha, va="bottom", fontsize=FS, zorder=4,
            bbox=dict(fc="white", ec="none", pad=0.2))


def note(i, txt, w=None, deny=None, dx=0.0, deny_left=False, ha="center"):
    yy = nxt() - 0.03
    y[0] -= 0.03
    x = X[i] + dx
    t = ax.text(x, yy, txt, ha=ha, va="center", fontsize=FS, zorder=4,
                bbox=dict(boxstyle="square,pad=0.35", fc="white", ec="#444", lw=0.6))
    if deny:
        fig.canvas.draw()
        bb = t.get_bbox_patch().get_window_extent().transformed(ax.transData.inverted())
        dx2 = (bb.x0 - 0.05) if deny_left else (bb.x1 + 0.05)
        ax.text(dx2, yy, deny, ha="right" if deny_left else "left", va="center", fontsize=FS - 0.2,
                style="italic", zorder=4, bbox=dict(fc="#F0F0F0", ec="#777", lw=0.5, ls="--", pad=1.2))


msg(0, 1, "UpdateProductPrice  [TLS 1.3; metadados: authorization, x-request-id, x-lamport]", align="left")
note(1, "AuditContext: IP, nó, request-id; Lamport", dx=-0.85, ha="left")
msg(1, 2, "startCall")
note(2, "valida JWT RS256 (assinatura, alg, iss, aud, exp)", deny="falha → UNAUTHENTICATED")
msg(2, 3, "startCall + Principal")
note(3, "papel ∈ {ADMIN, MERCHANT}?", deny="não → PERMISSION_DENIED")
msg(3, 4, "invoca o método")
msg(4, 5, "BEGIN; SELECT … FOR UPDATE")
note(4, "ABAC: tenant do produto; variação ≤ 50%", deny="não → ROLLBACK + PERMISSION_DENIED", deny_left=True)
msg(4, 5, "UPDATE + INSERT histórico")
msg(4, 6, "Append(PRICE_CHANGE) – antes do commit")
note(6, "hash(n) = SHA-256(hash(n−1) || … || evento)", dx=0.42, ha="right")
msg(6, 4, "AppendAck(seq, hash)", dashed=True)
ax.text(X[4] - 0.06, y[0] + STEP + 0.0, "sem ack → ROLLBACK + UNAVAILABLE (fail-closed)", ha="right", va="center",
        fontsize=FS - 0.2, style="italic", zorder=4, bbox=dict(fc="#F0F0F0", ec="#777", lw=0.5, ls="--", pad=1.2))
msg(4, 5, "COMMIT")
msg(4, 1, "close(OK) → grava evento ACCESS_ATTEMPT (sucesso ou falha) no audit-service", dashed=True)
msg(1, 0, "Product", dashed=True)

out = "/home/claude/sa3-marketplace-grpc/docs/diagramas/sequencia-chamada-rpc"
fig.savefig(out + ".png", dpi=300)
fig.savefig(out + ".svg")
print("y final", y[0])
