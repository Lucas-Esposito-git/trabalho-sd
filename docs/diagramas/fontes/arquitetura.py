"""Figura 1 - arquitetura (desenhada em polegadas reais: 6.0 x 3.1 in, fontes legiveis impressas a 15 cm)."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle, Ellipse, Arc

plt.rcParams["font.family"] = "DejaVu Sans"
W, H = 6.0, 3.1
fig = plt.figure(figsize=(W, H), dpi=300)
ax = fig.add_axes([0, 0, 1, 1]); ax.set_xlim(0, W); ax.set_ylim(0, H); ax.axis("off")
FS, FSB, FSE = 6.0, 6.6, 5.6


def box(x, y, w, h, title, sub, fc="white", ls="-"):
    ax.add_patch(FancyBboxPatch((x - w / 2, y - h / 2), w, h, boxstyle="round,pad=0,rounding_size=0.06",
                                fc=fc, ec="#222", lw=0.8, ls=ls, zorder=2))
    ax.text(x, y + h / 2 - 0.12, title, ha="center", va="center", fontsize=FSB, fontweight="bold", zorder=3)
    ax.text(x, y - 0.07, sub, ha="center", va="center", fontsize=FS, linespacing=1.25, zorder=3)


def group(x0, y0, x1, y1, label, bottom=False):
    ax.add_patch(FancyBboxPatch((x0, y0), x1 - x0, y1 - y0, boxstyle="round,pad=0,rounding_size=0.08",
                                fc="none", ec="#777", lw=0.7, ls="--", zorder=1))
    ax.text(x1 - 0.06, (y0 + 0.08) if bottom else (y1 - 0.09), label, ha="right" if bottom else "left", va="center", fontsize=FSE, color="#444", style="italic")


def arrow(pts, label=None, lpos=None, ls="-", ha="center"):
    xs, ys = zip(*pts)
    ax.plot(xs, ys, ls=ls, color="#222", lw=0.8, zorder=1.5)
    ax.annotate("", xy=pts[-1], xytext=pts[-2], arrowprops=dict(arrowstyle="-|>", color="#222", lw=0.8,
                mutation_scale=6, shrinkA=0, shrinkB=0), zorder=5)
    if label:
        ax.text(*lpos, label, fontsize=FSE, ha=ha, va="center", zorder=4,
                bbox=dict(fc="white", ec="none", pad=0.4))


# grupos de rede
group(4.25, 0.1, 5.95, 1.22, "rede backend (internal)", bottom=True)

# nos
box(0.78, 2.05, 1.3, 0.62, "marketplace-client", "lojista · entregador · admin\nroteiro demo / benchmark", fc="#EDEDED")
box(0.78, 0.72, 1.3, 0.62, "certs (init, sem rede)", "CA + certificados mTLS\nchaves JWT (RSA 2048)", ls=":")
box(2.86, 2.1, 1.95, 0.62, "identity-service :50051", "Login (BCrypt) → JWT RS256\nAudit → AuthN → RBAC")
box(2.86, 0.72, 1.95, 0.62, "marketplace-service :50052", "Catalog · Order · Payout\nAudit → AuthN → RBAC → ABAC")
box(5.1, 2.1, 1.65, 0.72, "audit-service :50053", "Append · AppendBatch\nQuery · VerifyChain\nhash chain + Lamport", fc="#E4E4E4")

# PostgreSQL (cilindro)
cx, cy, cw, ch = 5.1, 0.72, 1.4, 0.56
ax.add_patch(Rectangle((cx - cw / 2, cy - ch / 2), cw, ch, fc="#F3F3F3", ec="none", zorder=2))
ax.plot([cx - cw / 2] * 2, [cy - ch / 2, cy + ch / 2], color="#222", lw=0.8, zorder=2)
ax.plot([cx + cw / 2] * 2, [cy - ch / 2, cy + ch / 2], color="#222", lw=0.8, zorder=2)
ax.add_patch(Ellipse((cx, cy + ch / 2), cw, 0.14, fc="#F3F3F3", ec="#222", lw=0.8, zorder=2))
ax.add_patch(Arc((cx, cy - ch / 2), cw, 0.14, theta1=180, theta2=360, ec="#222", lw=0.8, zorder=2))
ax.text(cx, cy + 0.12, "PostgreSQL 16", ha="center", va="center", fontsize=FSB, fontweight="bold", zorder=3)
ax.text(cx, cy - 0.12, "1 banco e 1 usuário por serviço\naudit_db: só INSERT/SELECT", ha="center", va="center",
        fontsize=FSE, linespacing=1.2, zorder=3)

# conexoes
arrow([(1.43, 2.1), (1.885, 2.1)], "TLS 1.3\nLogin", (1.66, 2.3))
arrow([(1.43, 1.9), (1.66, 1.9), (1.66, 0.82), (1.885, 0.82)], "TLS 1.3\nBearer JWT", (1.66, 1.35))
arrow([(0.78, 2.36), (0.78, 2.95), (5.1, 2.95), (5.1, 2.46)], "mTLS + JWT (somente ADMIN): Query, VerifyChain", (2.95, 2.95))
arrow([(3.835, 2.1), (4.275, 2.1)], "mTLS", (4.05, 2.22))
arrow([(3.835, 0.85), (4.1, 0.85), (4.1, 1.95), (4.275, 1.95)], "mTLS", (4.1, 1.15))
arrow([(5.1, 1.74), (5.1, 1.07)], "JDBC", (5.28, 1.45))
arrow([(3.835, 0.6), (4.4, 0.6)], "JDBC", (4.12, 0.48))
arrow([(2.86, 1.79), (2.86, 1.42), (4.55, 1.42), (4.55, 1.05)], None, None)
ax.text(3.35, 1.42, "JDBC", fontsize=FSE, ha="center", va="center", bbox=dict(fc="white", ec="none", pad=0.4), zorder=4)
arrow([(1.43, 0.58), (1.885, 0.58)], "volumes", (1.66, 0.45), ls=":")

out = "/home/claude/sa3-marketplace-grpc/docs/diagramas/arquitetura"
fig.savefig(out + ".png", dpi=300)
fig.savefig(out + ".svg")
