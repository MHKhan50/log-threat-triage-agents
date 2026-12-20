"""Does a log anomaly detector that looks good on a random split still work when tested on later logs?

Data: HDFS_v1 from LogHub (Zhu et al., 2023; He et al.), 11.2M lines from a 203-node Hadoop cluster, 575,061 block
sessions labelled normal/anomalous by Hadoop experts. Downloaded from Zenodo at run time (record 8196385), not stored.

Each block becomes a count vector over log templates (numbers, IPs and block IDs masked). Splits:
  random  - 80/20 of blocks, shuffled;
  time    - first 80% of blocks by first-log time for training, the rest for testing.
Models: logistic regression and gradient boosting (supervised), isolation forest and PCA residual (trained on
normal training blocks only). Thresholds are chosen on a validation slice of the training data (best F1 for
supervised models; 99.5th percentile of normal scores for unsupervised ones), never on the test set.
Reported: precision, recall, F1 with 95% bootstrap intervals, and the share of test blocks with a template never seen
in training.
"""

from __future__ import annotations

import argparse
import io
import json
import re
import sys
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path

import numpy as np

RECORD = "https://zenodo.org/api/records/8196385"
HEAD = re.compile(r"^(\d{6}) (\d{6}) \d+ \w+ ([^:]+): (.*)$")
BLK = re.compile(r"blk_-?\d+")
MASKS = [
    (re.compile(r"blk_-?\d+"), "<BLK>"),
    (re.compile(r"/?\d+\.\d+\.\d+\.\d+(:\d+)?"), "<IP>"),
    (re.compile(r"\b\d+\b"), "<N>"),
]


DIGIT = re.compile(r"\d")
MAX_TEMPLATES = 2000


def template(component: str, msg: str) -> str:
    """Mask block IDs and IPs, then any remaining token that contains a digit (sizes, ports, task paths, ...)."""
    for rx, tok in MASKS[:2]:
        msg = rx.sub(tok, msg)
    return component + ": " + " ".join("<N>" if DIGIT.search(w) and not w.startswith("<") else w for w in msg.split())


def parse_lines(lines):
    """-> {block: (first_time 'yymmddHHMMSS', Counter(template))}, template index."""
    blocks, tpl = {}, {}
    for line in lines:
        m = HEAD.match(line.rstrip("\n"))
        if not m:
            continue
        t = m.group(1) + m.group(2)
        k = tpl.setdefault(template(m.group(3), m.group(4)), len(tpl))
        for b in set(BLK.findall(m.group(4))):
            if b not in blocks:
                blocks[b] = [t, Counter()]
            blocks[b][1][k] += 1
    return blocks, tpl


def download(out: Path) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    meta = json.load(urllib.request.urlopen(RECORD, timeout=120))
    f = next(x for x in meta["files"] if x["key"].startswith("HDFS_v1"))
    path = out / f["key"]
    if not path.exists():
        print("downloading", f["key"], round(f["size"] / 1e6), "MB", flush=True)
        urllib.request.urlretrieve(f["links"]["self"], path)
    return path


def load(zpath: Path):
    with zipfile.ZipFile(zpath) as z:
        names = z.namelist()
        log = next(n for n in names if n.endswith("HDFS.log"))
        lab = next(n for n in names if n.endswith("anomaly_label.csv"))
        labels = {}
        for row in io.TextIOWrapper(z.open(lab), encoding="utf-8"):
            b, _, y = row.strip().partition(",")
            if b.startswith("blk_"):
                labels[b] = int(y.strip().lower() == "anomaly")
        with z.open(log) as fh:
            blocks, tpl = parse_lines(io.TextIOWrapper(fh, encoding="utf-8", errors="ignore"))
    return blocks, tpl, labels


def matrix(blocks, labels, n_tpl):
    from scipy.sparse import csr_matrix

    ids = sorted((b for b in blocks if b in labels), key=lambda b: (blocks[b][0], b))
    rows, cols, vals = [], [], []
    for i, b in enumerate(ids):
        for k, c in blocks[b][1].items():
            rows.append(i)
            cols.append(k)
            vals.append(c)
    X = csr_matrix((vals, (rows, cols)), shape=(len(ids), n_tpl), dtype=np.float32)
    y = np.array([labels[b] for b in ids])
    return X, y, ids


def splits(n, seed=0):
    rng = np.random.default_rng(seed)
    perm = rng.permutation(n)
    cut = int(0.8 * n)
    return {"random": (np.sort(perm[:cut]), np.sort(perm[cut:])), "time": (np.arange(cut), np.arange(cut, n))}


def prf(y, pred):
    tp = int(((pred == 1) & (y == 1)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return p, r, (2 * p * r / (p + r) if p + r else 0.0)


def boot_f1(y, pred, n=500, seed=0):
    rng = np.random.default_rng(seed)
    vals = []
    for _ in range(n):
        i = rng.integers(0, len(y), len(y))
        vals.append(prf(y[i], pred[i])[2])
    return float(np.quantile(vals, 0.025)), float(np.quantile(vals, 0.975))


def fit_models(Xtr, ytr, Xva, yva, seed=0):
    """Return {name: score function}, each with its threshold chosen on the validation slice."""
    from sklearn.decomposition import TruncatedSVD
    from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
    from sklearn.linear_model import LogisticRegression

    tf = lambda X: np.log1p(X.toarray() if hasattr(X, "toarray") else X)
    A, V = tf(Xtr), tf(Xva)
    out = {}

    def best_thr(s, y):
        qs = np.unique(np.quantile(s, np.linspace(0.5, 0.9999, 400)))
        return max(qs, key=lambda t: prf(y, (s >= t).astype(int))[2])

    lr = LogisticRegression(max_iter=2000, class_weight="balanced").fit(A, ytr)
    out["logistic"] = (lambda X, m=lr: m.predict_proba(tf(X))[:, 1], best_thr(lr.predict_proba(V)[:, 1], yva))
    gb = HistGradientBoostingClassifier(max_iter=200, random_state=seed).fit(A, ytr)
    out["boosting"] = (lambda X, m=gb: m.predict_proba(tf(X))[:, 1], best_thr(gb.predict_proba(V)[:, 1], yva))
    N = A[ytr == 0]
    iso = IsolationForest(n_estimators=200, random_state=seed).fit(N)
    s_iso = lambda X, m=iso: -m.score_samples(tf(X))
    out["isolation_forest"] = (s_iso, float(np.quantile(s_iso(Xva[yva == 0]), 0.995)))
    mu = N.mean(0)
    k = max(1, min(10, N.shape[1] - 1))
    svd = TruncatedSVD(k, random_state=seed).fit(N - mu)

    def s_pca(X, svd=svd, mu=mu):
        Z = tf(X) - mu
        return ((Z - svd.inverse_transform(svd.transform(Z))) ** 2).sum(1)

    out["pca_residual"] = (s_pca, float(np.quantile(s_pca(Xva[yva == 0]), 0.995)))
    return out


def evaluate(X, y, seed=0):
    res = {}
    for name, (tr, te) in splits(X.shape[0], seed).items():
        cut = int(0.875 * len(tr))  # last 1/8 of training (in its own order) = validation
        fit, va = tr[:cut], tr[cut:]
        if name == "random":
            fit, va = tr[np.random.default_rng(seed + 1).permutation(len(tr))[:cut]], None
            va = np.setdiff1d(tr, fit)
        seen = np.asarray((X[fit] > 0).sum(0)).ravel() > 0
        unseen = np.asarray((X[te][:, ~seen] > 0).sum(1)).ravel() > 0
        models = fit_models(X[fit], y[fit], X[va], y[va], seed)
        res[name] = {
            "n_train": int(len(fit)),
            "n_test": int(len(te)),
            "test_anomaly_rate": float(y[te].mean()),
            "train_anomaly_rate": float(y[fit].mean()),
            "test_unseen_template_share": float(unseen.mean()),
            "anomaly_rate_among_unseen": float(y[te][unseen].mean()) if unseen.any() else None,
            "models": {},
        }
        for m, (score, thr) in models.items():
            pred = (score(X[te]) >= thr).astype(int)
            p, r, f = prf(y[te], pred)
            lo, hi = boot_f1(y[te], pred, seed=seed)
            res[name]["models"][m] = {"precision": p, "recall": r, "f1": f, "f1_lo": lo, "f1_hi": hi}
        if name == "time":
            # Label-free recalibration: re-set each unsupervised threshold at the 99th percentile of the scores of the
            # first 10% of the later logs (no labels used), then score the remaining 90% with old and new thresholds.
            n_cal = max(1, int(0.1 * len(te)))
            cal, ev = te[:n_cal], te[n_cal:]
            rec = {}
            for m in ("isolation_forest", "pca_residual"):
                score, thr = models[m]
                s_ev = score(X[ev])
                new_thr = float(np.quantile(score(X[cal]), 0.99))
                for lab, t_ in (("original_threshold", thr), ("recalibrated", new_thr)):
                    pred = (s_ev >= t_).astype(int)
                    p_, r_, f_ = prf(y[ev], pred)
                    lo, hi = boot_f1(y[ev], pred, seed=seed)
                    rec[f"{m}:{lab}"] = {
                        "precision": p_,
                        "recall": r_,
                        "f1": f_,
                        "f1_lo": lo,
                        "f1_hi": hi,
                        "alarm_rate": float(pred.mean()),
                    }
            res[name]["recalibrated_on_first_10pct"] = {
                "n_eval": int(len(ev)),
                "eval_anomaly_rate": float(y[ev].mean()),
                **rec,
            }
            print("recalibration", json.dumps({k: round(v["f1"], 3) for k, v in rec.items()}), flush=True)
        print(name, json.dumps({m: round(v["f1"], 3) for m, v in res[name]["models"].items()}), flush=True)
    return res


def figure(res, out: Path):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    models = list(res["random"]["models"])
    x = np.arange(len(models))
    w = 0.38
    col = {"random": "#1f5fb4", "time": "#e8b400"}
    fig, ax = plt.subplots(1, 3, figsize=(13, 4))
    for j, met in enumerate(("f1", "precision", "recall")):
        for i, s in enumerate(("random", "time")):
            v = [res[s]["models"][m][met] for m in models]
            kw = {}
            if met == "f1":
                kw = {
                    "yerr": [
                        [v[k] - res[s]["models"][m]["f1_lo"] for k, m in enumerate(models)],
                        [res[s]["models"][m]["f1_hi"] - v[k] for k, m in enumerate(models)],
                    ],
                    "capsize": 3,
                }
            ax[j].bar(x + (i - 0.5) * w, v, w - 0.03, color=col[s], label=f"{s} split", **kw)
        ax[j].set_xticks(x, [m.replace("_", "\n") for m in models], fontsize=8)
        ax[j].set_ylim(0, 1.05)
        ax[j].set_title({"f1": "F1 (95% CI)", "precision": "Precision", "recall": "Recall"}[met])
        ax[j].spines[["top", "right"]].set_visible(False)
        ax[j].grid(axis="y", alpha=0.3)
        ax[j].set_axisbelow(True)
    ax[0].legend(frameon=False, fontsize=8)
    fig.tight_layout()
    fig.savefig(out / "hdfs_split.png", dpi=150)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="results")
    ap.add_argument("--data", default="data_hdfs")
    a = ap.parse_args(argv)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    blocks, tpl, labels = load(download(Path(a.data)))
    print(f"{len(tpl)} templates", flush=True)
    if len(tpl) > MAX_TEMPLATES:  # a dense block x template matrix would not fit in memory
        sys.exit(f"{len(tpl)} templates: masking failed; examples: {list(tpl)[:5]}")
    X, y, ids = matrix(blocks, labels, len(tpl))
    print(f"{X.shape[0]} labelled blocks, {len(tpl)} templates, anomaly rate {y.mean():.4f}", flush=True)
    res_templates = sorted(tpl, key=tpl.get)
    res = {
        "n_blocks": int(X.shape[0]),
        "n_templates": len(tpl),
        "anomaly_rate": float(y.mean()),
        "first_time": blocks[ids[0]][0],
        "last_time": blocks[ids[-1]][0],
        "splits": evaluate(X, y),
    }
    res["templates"] = res_templates
    (out / "summary.json").write_text(json.dumps(res, indent=1))
    figure(res["splits"], out)


if __name__ == "__main__":
    main()
