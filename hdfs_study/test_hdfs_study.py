import random

import hdfs_study as h

LINES = [
    "081109 203615 148 INFO dfs.DataNode$PacketResponder: PacketResponder 1 for block blk_{b} terminating",
    "081109 203807 222 INFO dfs.DataNode$PacketResponder: Received block blk_{b} of size 67108864 from /10.250.19.102",
    "081109 204005 35 INFO dfs.FSNamesystem: BLOCK* NameSystem.addStoredBlock: blockMap updated: 10.251.73.220:50010 is added to blk_{b} size 67108864",
]
BAD = "081109 204106 329 WARN dfs.DataNode$PacketResponder: IOException in BlockReceiver.run(): blk_{b} broken pipe"


def test_template_masks_ids_and_numbers():
    a = h.template("dfs.X", "Received block blk_123 of size 67108864 from /10.250.19.102:50010")
    b = h.template("dfs.X", "Received block blk_-99 of size 1 from /10.1.1.1")
    assert a == b == "dfs.X: Received block <BLK> of size <N> from <IP>"
    c = h.template(
        "dfs.FSNamesystem",
        "BLOCK* NameSystem.allocateBlock: /user/root/rand/_temporary/_task_200811092030_0001_m_000590_0/part-00590. blk_-1608999687919862906",
    )
    d = h.template(
        "dfs.FSNamesystem",
        "BLOCK* NameSystem.allocateBlock: /user/root/rand3/_temporary/_task_200811101024_0002_m_001244_0/part-01244. blk_7503483334202473044",
    )
    assert c == d


def test_parse_and_matrix():
    lines, labels = [], {}
    rng = random.Random(0)
    for i in range(400):
        b = str(1000 + i)
        bad = rng.random() < 0.1
        lines += [l.format(b=b) for l in LINES] + ([BAD.format(b=b)] if bad else [])
        labels[f"blk_{b}"] = int(bad)
    blocks, tpl = h.parse_lines(lines)
    assert len(tpl) == 4 and len(blocks) == 400
    X, y, ids = h.matrix(blocks, labels, len(tpl))
    assert X.shape == (400, 4) and y.sum() == sum(labels.values())
    res = h.evaluate(X, y)
    assert res["random"]["models"]["logistic"]["f1"] > 0.9
    assert set(res) == {"random", "time"}
    rc = res["time"]["recalibrated_on_first_10pct"]
    assert {"pca_residual:recalibrated", "isolation_forest:original_threshold"} <= set(rc)
